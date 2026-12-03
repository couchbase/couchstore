/* -*- Mode: C; tab-width: 4; c-basic-offset: 4; indent-tabs-mode: nil -*- */
#include "couchstore_config.h"

#include <fcntl.h>
#include <phosphor/phosphor.h>
#include <platform/cb_malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <platform/compress.h>

#include "bitfield.h"
#include "crc32.h"
#include "crypto.h"
#include "internal.h"
#include "iobuffer.h"
#include "iovec_util.h"
#include "log_last_internal_error.h"
#include "util.h"

#include <cbcrypto/key_derivation.h>
#include <folly/small_vector.h>
#include <gsl/gsl-lite.hpp>

#include <algorithm>
#include <optional>
#include <span>

static void stop_trace() {
    PHOSPHOR_INSTANCE.stop();
}

couchstore_error_t tree_file_open(tree_file* file,
                                  const char *filename,
                                  int openflags,
                                  crc_mode_e crc_mode,
                                  FileOpsInterface* ops,
                                  tree_file_options file_options)
{
    if(filename == nullptr || file == nullptr || ops == nullptr) {
        return COUCHSTORE_ERROR_INVALID_ARGUMENTS;
    }

    couchstore_error_t errcode = COUCHSTORE_SUCCESS;

    try {
        errcode = file->close();
        if (errcode != COUCHSTORE_SUCCESS) {
            return errcode;
        }
        file->crc_mode = crc_mode;
        file->options = file_options;
        file->path = filename;
    } catch (const std::bad_alloc&) {
        error_pass(COUCHSTORE_ERROR_ALLOC_FAIL);
    } catch (const std::exception&) {
        error_pass(COUCHSTORE_ERROR_INVALID_ARGUMENTS);
    }

    if (file_options.buf_io_enabled) {
        buffered_file_ops_params params((openflags == O_RDONLY),
                                        file_options.tracing_enabled,
                                        file_options.write_validation_enabled,
                                        file_options.mprotect_enabled,
                                        file_options.buf_io_read_unit_size,
                                        file_options.buf_io_read_buffers);

        file->ops = couch_get_buffered_file_ops(&file->lastError, ops,
                                                &file->handle, params);
    } else {
        file->ops = ops;
        file->handle = file->ops->constructor(&file->lastError);
    }

    error_unless(file->ops && file->handle, COUCHSTORE_ERROR_ALLOC_FAIL);

    error_pass(file->ops->open(&file->lastError, &file->handle,
                               filename, openflags));
    file->handle_open = true;

    if (file->options.periodic_sync_bytes != 0) {
        error_pass(file->ops->set_periodic_sync(
                file->handle, file->options.periodic_sync_bytes));
    }
    if (file->options.tracing_enabled) {
        error_pass(file->ops->set_tracing_enabled(file->handle));
    }
    if (file->options.write_validation_enabled) {
        error_pass(file->ops->set_write_validation_enabled(file->handle));
    }
    if (file->options.mprotect_enabled) {
        error_pass(file->ops->set_mprotect_enabled(file->handle));
    }
cleanup:
    if (errcode != COUCHSTORE_SUCCESS) {
        (void)file->close();
    }
    return errcode;
}

couchstore_error_t tree_file::close() {
    couchstore_error_t errcode = COUCHSTORE_SUCCESS;
    if (ops && handle) {
        if (handle_open) {
            errcode = ops->close(&lastError, handle);
        }
        ops->destructor(handle);
    }
    pos = 0;
    ops = nullptr;
    handle = nullptr;
    handle_open = false;
    crc_mode = CRC_UNKNOWN;
    options = {};
    path.clear();
    ciphers.clear();
    cipher_key.clear();
    cipher_keyid.clear();
    cipher_kind = cb::crypto::Cipher::None;
    cipher_read_legacy = false;
    return errcode;
}

tree_file::~tree_file() {
    (void)close();
}

cb::crypto::SymmetricCipher& tree_file::get_cipher(cs_off_t offset) {
    // Index 0 is the file key (version 14 chunks), index N+1 is the key for
    // segment N. cipher_interval is a multiple of the block size, so a chunk
    // at a block boundary maps to the same segment whether it is read from
    // the boundary or from one byte ahead.
    const uint64_t idx =
            (offset < 0) ? 0
                         : (static_cast<uint64_t>(offset) / cipher_interval) +
                                   1;
    if (idx < ciphers.size() && ciphers[idx]) {
        return *ciphers[idx];
    }
    std::unique_ptr<cb::crypto::SymmetricCipher> cipher;
    if (idx == 0) {
        cipher = cb::crypto::SymmetricCipher::create(cipher_kind, cipher_key);
    } else {
        std::array<char, 19 + 8> context;
        const auto counter = encode_raw64(idx);
        static_assert(sizeof(counter) == 8);
        memcpy(context.data(), "couchstore/segment/", 19);
        memcpy(context.data() + 19, &counter, sizeof(counter));
        cipher = cb::crypto::SymmetricCipher::create(
                cipher_kind,
                cb::crypto::deriveKey(cipher_key.size(),
                                      cipher_key,
                                      "SegmentKey",
                                      {context.data(), context.size()}));
    }
    if (idx >= ciphers.size()) {
        ciphers.resize(idx + 1);
    }
    ciphers[idx] = std::move(cipher);
    return *ciphers[idx];
}

/**
 * Read bytes from the database file, skipping over the header-detection
 * bytes (block prefixes) at every block boundary.
 *
 * The data and the block prefixes are read with a single scatter read
 * (data straight into dst, and the block prefixes into a separate array)
 * instead of one read per block.
 *
 * @param file the file to read from
 * @param pos the position to read from; on success updated to the position
 *            following the data (skipping a block prefix located there)
 * @param len number of bytes of data to read
 * @param dst where to store the data
 * @param expected_prefix if set, verify that all block prefixes read
 *                        (located within the data) have this value
 */
static couchstore_error_t read_skipping_prefixes(
        tree_file* file,
        cs_off_t* pos,
        size_t len,
        void* dst,
        std::optional<DiskBlockType> expected_prefix = {}) {
    // Build the list of segments to read into; block prefixes are
    // marked with a nullptr and get their storage assigned once we know
    // how many there are.
    folly::small_vector<iovec, 8> segments;
    size_t num_prefixes = 0;
    const cs_off_t start = *pos;
    cs_off_t end = start;
    auto* out = static_cast<char*>(dst);
    while (len > 0) {
        if (end % COUCH_BLOCK_SIZE == 0) {
            segments.push_back({nullptr, 1});
            ++num_prefixes;
            ++end;
            continue;
        }
        const size_t chunk = std::min(
                len, size_t(COUCH_BLOCK_SIZE - (end % COUCH_BLOCK_SIZE)));
        segments.push_back({out, chunk});
        out += chunk;
        len -= chunk;
        end += chunk;
    }

    folly::small_vector<uint8_t, 8> prefixes(num_prefixes);
    auto next_prefix = prefixes.begin();
    for (auto& segment : segments) {
        if (segment.iov_base == nullptr) {
            segment.iov_base = &*next_prefix++;
        }
    }

    std::span<iovec> pending(segments.data(), segments.size());
    cs_off_t offset = start;
    while (!pending.empty()) {
        const auto got_bytes =
                file->ops->preadv(&file->lastError,
                                  file->handle,
                                  pending.data(),
                                  gsl::narrow<int>(pending.size()),
                                  offset);
        if (got_bytes < 0) {
            return (couchstore_error_t)got_bytes;
        } else if (got_bytes == 0) {
            return COUCHSTORE_ERROR_READ;
        }
        iovec_advance(pending, got_bytes);
        offset += got_bytes;
    }

    if (expected_prefix) {
        for (const auto prefix : prefixes) {
            if (prefix != uint8_t(*expected_prefix)) {
                log_last_internal_error(
                        "Couchstore::read_skipping_prefixes() "
                        "Invalid block prefix:%u expected:%u pos:%" PRId64
                        " len:%" PRId64,
                        unsigned(prefix),
                        unsigned(*expected_prefix),
                        start,
                        end - start);
                stop_trace();
                return COUCHSTORE_ERROR_CORRUPT;
            }
        }
    }

    // Skip the block prefix if we ended at a block boundary
    if (end % COUCH_BLOCK_SIZE == 0) {
        ++end;
    }
    *pos = end;
    return COUCHSTORE_SUCCESS;
}

/**
 * uint32_t value with only its highest bit set
 *
 * Used to set/test/mask that bit when dealing with chunk lengths.
 * Unencrypted data chunk lengths have the highest bit set, to
 * differentiate them from header chunks. Encrypted data chunk lengths
 * have it clear for version 14 chunks and set for version 15 chunks.
 * Whether data chunks are encrypted is determined by the metadata header,
 * not by this bit.
 */
constexpr uint32_t high_bit_set = 0x80000000;

static int pread_encrypted(tree_file* file, cs_off_t pos, char** ret_ptr) {
    const auto initPos = pos;

    try {
        uint32_t chunkLen;
        auto err = read_skipping_prefixes(
                file, &pos, sizeof(chunkLen), &chunkLen, DiskBlockType::Data);
        if (err < 0) {
            return err;
        }
        chunkLen = ntohl(chunkLen);
        const bool legacy = !(chunkLen & high_bit_set);
        if (legacy && !file->cipher_read_legacy) {
            log_last_internal_error(
                    "Couchstore::pread_encrypted() "
                    "Legacy chunk length:%u pos:%" PRId64,
                    chunkLen,
                    initPos);
            stop_trace();
            return COUCHSTORE_ERROR_CORRUPT;
        }
        auto& cipher = file->get_cipher(legacy ? -1 : initPos);
        const size_t nonceSize = cipher.getNonceSize();
        const size_t macSize = cipher.getMacSize();
        const size_t minSize = legacy ? macSize : macSize + nonceSize;
        const auto chunkSize = chunkLen & ~high_bit_set;
        if (chunkSize < minSize) {
            log_last_internal_error(
                    "Couchstore::pread_encrypted() "
                    "Invalid chunk length:%u pos:%" PRId64,
                    chunkLen,
                    initPos);
            stop_trace();
            return COUCHSTORE_ERROR_CORRUPT;
        }

        // pread_* return a cb_malloc:ed pointer.
        // Manage the pointer with unique_ptr until it can be successfully
        // returned.
        std::unique_ptr<char, cb_free_deleter> buf{
                reinterpret_cast<char*>(cb_malloc(chunkSize))};
        if (!buf) {
            return COUCHSTORE_ERROR_ALLOC_FAIL;
        }
        err = read_skipping_prefixes(
                file, &pos, chunkSize, buf.get(), DiskBlockType::Data);
        if (err < 0) {
            return err;
        }

        const size_t msgSize = chunkSize - minSize;
        if (legacy) {
            // Decrypt inplace
            cipher.decrypt(offset2nonce(initPos),
                           {buf.get(), msgSize},
                           {buf.get() + msgSize, macSize},
                           {buf.get(), msgSize});
        } else {
            // Layout: ciphertext, MAC, nonce.
            // Offset authenticated as Associated Data
            const auto ad = encode_raw64(offset2nonce(initPos));
            // Decrypt inplace
            cipher.decrypt({buf.get() + msgSize + macSize, nonceSize},
                           {buf.get(), msgSize},
                           {buf.get() + msgSize, macSize},
                           {buf.get(), msgSize},
                           {reinterpret_cast<const char*>(&ad), sizeof(ad)});
        }
        *ret_ptr = buf.release();
        return gsl::narrow<int>(msgSize);
    } catch (const cb::crypto::MacVerificationError& ex) {
        log_last_internal_error("Couchstore::pread_encrypted() pos:%" PRId64
                                " %s",
                                initPos,
                                ex.what());
        stop_trace();
        return COUCHSTORE_ERROR_CHECKSUM_FAIL;
    } catch (const std::bad_alloc&) {
        return COUCHSTORE_ERROR_ALLOC_FAIL;
    } catch (const std::exception& ex) {
        log_last_internal_error("Couchstore::pread_encrypted() pos:%" PRId64
                                " %s",
                                initPos,
                                ex.what());
        return COUCHSTORE_ERROR_DECRYPT;
    }
}

/*
 * Common subroutine of pread_bin, pread_compressed and pread_header.
 * Parameters and return value are the same as for pread_bin,
 * except the 'max_header_size' parameter which is greater than 0 if
 * reading a header, 0 otherwise.
 */
static int pread_bin_internal(tree_file *file,
                              cs_off_t pos,
                              char **ret_ptr,
                              uint32_t max_header_size)
{
    if (file->cipher_kind != cb::crypto::Cipher::None && !max_header_size) {
        return pread_encrypted(file, pos, ret_ptr);
    }

    const auto init_pos = pos;
    struct {
        uint32_t chunk_len;
        uint32_t crc32;
    } info;

    // Headers don't have a well defined block prefix in the continuation
    // blocks (couchstore_commit_ex writes them as Data and only flips the
    // first block prefix to Header, other paths use the header's block
    // type), so only verify the block prefixes for data chunks
    std::optional<DiskBlockType> expected_prefix;
    if (!max_header_size) {
        expected_prefix = DiskBlockType::Data;
    }

    couchstore_error_t err = read_skipping_prefixes(
            file, &pos, sizeof(info), &info, expected_prefix);
    if (err < 0) {
        return err;
    }

    info.chunk_len = ntohl(info.chunk_len);
    if ((max_header_size != 0) != !(info.chunk_len & high_bit_set)) {
        // High bit must not be set for header chunks
        // and must be set for unencrypted data chunks
        log_last_internal_error(
                "Couchstore::pread_bin_internal() "
                "Invalid chunk length:%u max_header_size:%u pos:%" PRId64,
                info.chunk_len,
                max_header_size,
                init_pos);
        stop_trace();
        return COUCHSTORE_ERROR_CORRUPT;
    }
    info.chunk_len &= ~high_bit_set;
    if (max_header_size) {
        if (info.chunk_len < 4 || info.chunk_len > max_header_size) {
            log_last_internal_error(
                    "Couchstore::pread_bin_internal() "
                    "Invalid header length:%u max_header_size:%u pos:%" PRId64,
                    info.chunk_len,
                    max_header_size,
                    init_pos);
            stop_trace();
            return COUCHSTORE_ERROR_CORRUPT;
        }
        info.chunk_len -= 4; // Header len includes CRC len.
    }
    info.crc32 = ntohl(info.crc32);

    uint8_t* buf = static_cast<uint8_t*>(cb_malloc(info.chunk_len));
    if (!buf) {
        return COUCHSTORE_ERROR_ALLOC_FAIL;
    }
    err = read_skipping_prefixes(
            file, &pos, info.chunk_len, buf, expected_prefix);

    if (!err && !perform_integrity_check(
                        buf, info.chunk_len, info.crc32, file->crc_mode)) {
        log_last_internal_error(
                "Couchstore::pread_bin_internal() "
                "Checksum fail length:%u crc:%u pos:%" PRId64,
                info.chunk_len,
                info.crc32,
                init_pos);
        stop_trace();
        err = COUCHSTORE_ERROR_CHECKSUM_FAIL;
    }

    if (err < 0) {
        cb_free(buf);
        return err;
    }

    *ret_ptr = reinterpret_cast<char*>(buf);
    return info.chunk_len;
}

int pread_header(tree_file *file,
                 cs_off_t pos,
                 char **ret_ptr,
                 uint32_t max_header_size)
{
    if (max_header_size == 0) {
        return COUCHSTORE_ERROR_INVALID_ARGUMENTS;
    }

    ScopedFileTag tag(file->ops, file->handle, FileTag::FileHeader);
    return pread_bin_internal(file, pos + 1, ret_ptr, max_header_size);
}

int pread_compressed(tree_file *file, cs_off_t pos, char **ret_ptr)
{
    char *compressed_buf;
    int len = pread_bin_internal(file, pos, &compressed_buf, 0);
    if (len < 0) {
        return len;
    }

    auto allocator = cb::compression::Allocator{
        cb::compression::Allocator::Mode::Malloc};

    cb::compression::Buffer buffer(allocator);
    try {
        if (!cb::compression::inflateSnappy(
                    {compressed_buf, size_t(len)},
                    buffer,
                    std::numeric_limits<size_t>::max())) {
            cb_free(compressed_buf);
            log_last_internal_error("Couchstore::pread_compressed() "
                     "Invalid compressed buffer length:%d pos:%" PRId64, len, pos);
            stop_trace();
            return COUCHSTORE_ERROR_CORRUPT;
        }
    } catch (const std::bad_alloc&) {
        cb_free(compressed_buf);
        return COUCHSTORE_ERROR_ALLOC_FAIL;
    }

    cb_free(compressed_buf);

    len = gsl::narrow_cast<int>(buffer.size());
    *ret_ptr = buffer.release();
    return len;
}

int pread_bin(tree_file *file, cs_off_t pos, char **ret_ptr)
{
    return pread_bin_internal(file, pos, ret_ptr, 0);
}
