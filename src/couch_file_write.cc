/*
 *     Copyright 2020 Couchbase, Inc.
 *
 *   Licensed under the Apache License, Version 2.0 (the "License");
 *   you may not use this file except in compliance with the License.
 *   You may obtain a copy of the License at
 *
 *       http://www.apache.org/licenses/LICENSE-2.0
 *
 *   Unless required by applicable law or agreed to in writing, software
 *   distributed under the License is distributed on an "AS IS" BASIS,
 *   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *   See the License for the specific language governing permissions and
 *   limitations under the License.
 */
#include "couchstore_config.h"

#include "bitfield.h"
#include "crc32.h"
#include "crypto.h"
#include "internal.h"
#include "iovec_util.h"
#include "log_last_internal_error.h"
#include "util.h"

#include <folly/small_vector.h>
#include <libcouchstore/couch_db.h>
#include <phosphor/phosphor.h>
#include <platform/compress.h>
#include <sys/types.h>
#include <algorithm>
#include <cstdint>
#include <span>

namespace {
/**
 * Helper class to build the list of memory segments to write for a
 * (sequence of) buffer(s) to be written contiguously starting at a given
 * file offset, inserting the one byte block prefix (the DiskBlockType) at
 * every block boundary. All segments are then written with as few
 * pwritev() calls as possible instead of one pwrite() per segment.
 *
 * Note: The segments refer to the memory added (and the block prefix
 * stored in the object), so all of it must stay valid until write()
 * returns.
 */
class BlockWriter {
public:
    BlockWriter(DiskBlockType blockType, cs_off_t pos)
        : prefix(uint8_t(blockType)), start(pos), end(pos) {
    }

    BlockWriter(const BlockWriter&) = delete;
    BlockWriter& operator=(const BlockWriter&) = delete;

    /// Add data to be written as-is (no block prefix handling)
    void addRaw(const void* buf, size_t nbytes) {
        segments.push_back({const_cast<void*>(buf), nbytes});
        end += nbytes;
    }

    /// Add data to be written, inserting block prefixes as needed
    void add(const void* buf, size_t nbytes) {
        const auto* src = static_cast<const char*>(buf);
        while (nbytes > 0) {
            if (end % COUCH_BLOCK_SIZE == 0) {
                segments.push_back({&prefix, 1});
                ++end;
                continue;
            }
            const size_t chunk = std::min(
                    nbytes,
                    size_t(COUCH_BLOCK_SIZE - (end % COUCH_BLOCK_SIZE)));
            segments.push_back({const_cast<char*>(src), chunk});
            src += chunk;
            nbytes -= chunk;
            end += chunk;
        }
    }

    /**
     * Write all of the added segments to the file
     *
     * @return the number of bytes written (including block prefixes), or
     *         a negative couchstore_error_t
     */
    ssize_t write(tree_file* file) {
        if (file->options.tracing_enabled) {
            // calculate CRC for each piece written and trace it.
            cs_off_t offset = start;
            for (const auto& segment : segments) {
                TRACE_INSTANT2(
                        "couchstore_write",
                        "write_entire_buffer",
                        "offset",
                        offset,
                        "nbytes&CRC",
                        segment.iov_len << 32 |
                                get_checksum(reinterpret_cast<const uint8_t*>(
                                                     segment.iov_base),
                                             segment.iov_len,
                                             CRC32C));
                offset += segment.iov_len;
            }
        }

        std::span<iovec> pending(segments.data(), segments.size());
        cs_off_t offset = start;
        while (!pending.empty()) {
            const auto written =
                    file->ops->pwritev(&file->lastError,
                                       file->handle,
                                       pending.data(),
                                       gsl::narrow<int>(pending.size()),
                                       offset);
            if (written < 0) {
                return written;
            }
            iovec_advance(pending, written);
            offset += written;
        }
        return static_cast<ssize_t>(end - start);
    }

private:
    /// The block prefix all block boundary segments refer to
    uint8_t prefix;
    /// File offset of the first segment
    const cs_off_t start;
    /// File offset after the last segment
    cs_off_t end;
    folly::small_vector<iovec, 8> segments;
};
} // namespace

static ssize_t raw_write(const DiskBlockType diskBlockType,
                         tree_file* file,
                         const sized_buf* buf,
                         cs_off_t pos) {
    BlockWriter writer(diskBlockType, pos);
    writer.add(buf->buf, buf->size);
    return writer.write(file);
}

couchstore_error_t write_header(tree_file* file,
                                const sized_buf* buf,
                                cs_off_t* pos,
                                DiskBlockType blockType) {
    cs_off_t write_pos = align_to_next_block(file->pos);
    ssize_t written;
    uint32_t size = htonl(gsl::narrow_cast<uint32_t>(buf->size) +
                          4); // Len before header includes hash len.
    uint32_t crc32 = htonl(get_checksum(reinterpret_cast<uint8_t*>(buf->buf),
                                        buf->size,
                                        file->crc_mode));
    uint8_t headerbuf[1 + 4 + 4];

    *pos = write_pos;

    // Write the header's block header
    headerbuf[0] = uint8_t(blockType);
    memcpy(&headerbuf[1], &size, 4);
    memcpy(&headerbuf[5], &crc32, 4);

    // The header's block header starts with the block prefix, so it is
    // written as-is
    BlockWriter writer(blockType, write_pos);
    writer.addRaw(headerbuf, sizeof(headerbuf));
    writer.add(buf->buf, buf->size);
    written = writer.write(file);
    if (written < 0) {
        if (file->options.tracing_enabled) {
            TRACE_INSTANT1(
                    "couchstore_write", "write_header", "written", write_pos);
        }
        return (couchstore_error_t)written;
    }
    write_pos += written;
    file->pos = write_pos;

    return COUCHSTORE_SUCCESS;
}

static couchstore_error_t write_encrypted(tree_file* file,
                                          const sized_buf* buf,
                                          cs_off_t* pos,
                                          size_t* disk_size) {
    // Always write version 15 chunks: encrypted with the key of the
    // segment they are written to, with a random nonce, and the offset
    // authenticated as associated data
    try {
        folly::small_vector<char, COUCH_BLOCK_SIZE> buffer;
        const auto writePos = file->pos;
        auto& cipher = file->get_cipher(writePos);
        const auto ad = encode_raw64(offset2nonce(writePos));
        const auto macSize = cipher.getMacSize();
        const auto nonceSize = cipher.getNonceSize();
        const auto payloadSize = buf->size + macSize + nonceSize;

        if (payloadSize >= (1UL << 31)) {
            log_last_internal_error(
                    "Couchstore::write_encrypted() "
                    "size:%zu too big",
                    payloadSize);
            return COUCHSTORE_ERROR_INVALID_ARGUMENTS;
        }

        buffer.resize(payloadSize + sizeof(uint32_t));
        const auto ct = buffer.data() + sizeof(uint32_t);
        const auto mac = ct + buf->size;
        const auto nonce = mac + macSize;
        cb::crypto::randomBytes({nonce, nonceSize});
        cipher.encrypt({nonce, nonceSize},
                       {ct, buf->size},
                       {mac, macSize},
                       {buf->buf, buf->size},
                       {reinterpret_cast<const char*>(&ad), sizeof(ad)});
        // Prefix with ciphertext size, with the highest bit set to mark a
        // version 15 chunk
        auto chunkLen = gsl::narrow_cast<uint32_t>(payloadSize) | 0x80000000;
        chunkLen = htonl(chunkLen);
        memcpy(buffer.data(), &chunkLen, sizeof(chunkLen));

        sized_buf chunkBuf{buffer.data(), buffer.size()};
        const auto written =
                raw_write(DiskBlockType::Data, file, &chunkBuf, writePos);
        if (written < 0) {
            return static_cast<couchstore_error_t>(written);
        }
        file->pos = writePos + written;
        if (pos) {
            *pos = writePos;
        }
        if (disk_size) {
            *disk_size = buffer.size();
        }
        return COUCHSTORE_SUCCESS;
    } catch (const std::bad_alloc&) {
        return COUCHSTORE_ERROR_ALLOC_FAIL;
    } catch (const std::exception& ex) {
        log_last_internal_error("Couchstore::write_encrypted() %s", ex.what());
        return COUCHSTORE_ERROR_ENCRYPT;
    }
}

couchstore_error_t db_write_buf(tree_file* file,
                                const sized_buf* buf,
                                cs_off_t* pos,
                                size_t* disk_size) {
    if (file->cipher_kind != cb::crypto::Cipher::None) {
        return write_encrypted(file, buf, pos, disk_size);
    }

    cs_off_t write_pos = file->pos;
    cs_off_t end_pos = write_pos;
    ssize_t written;
    uint32_t size = htonl(gsl::narrow_cast<uint32_t>(buf->size) | 0x80000000);
    uint32_t crc32 = htonl(get_checksum(reinterpret_cast<uint8_t*>(buf->buf),
                                        buf->size,
                                        file->crc_mode));
    char headerbuf[4 + 4];

    // Write the buffer's header:
    memcpy(&headerbuf[0], &size, 4);
    memcpy(&headerbuf[4], &crc32, 4);

    if ((file->options.tracing_enabled) && (size == 0 && crc32 == 0)) {
        TRACE_INSTANT2("couchstore_write",
                       "Warning:db_write_buf",
                       "size",
                       size,
                       "CRC",
                       crc32);
    }

    BlockWriter writer(DiskBlockType::Data, end_pos);
    writer.add(headerbuf, sizeof(headerbuf));
    writer.add(buf->buf, buf->size);
    written = writer.write(file);
    if (written < 0) {
        return static_cast<couchstore_error_t>(written);
    }
    end_pos += written;

    if (pos) {
        *pos = write_pos;
    }

    file->pos = end_pos;
    if (disk_size) {
        *disk_size = sizeof(headerbuf) + buf->size;
    }

    return COUCHSTORE_SUCCESS;
}

couchstore_error_t db_write_buf_compressed(tree_file *file,
                                           const sized_buf *buf,
                                           cs_off_t *pos,
                                           size_t *disk_size)
{
    cb::compression::Buffer buffer;
    try {
        if (!cb::compression::deflateSnappy({buf->buf, buf->size}, buffer)) {
            log_last_internal_error("Couchstore::db_write_buf_compressed() "
                                    "Compression failed buffer size:%zu", buf->size);
            return COUCHSTORE_ERROR_CORRUPT;
        }
    } catch (const std::bad_alloc&) {
        return COUCHSTORE_ERROR_ALLOC_FAIL;
    }

    sized_buf to_write{};
    to_write.buf = buffer.data();
    to_write.size = buffer.size();

    return db_write_buf(file, &to_write, pos, disk_size);
}
