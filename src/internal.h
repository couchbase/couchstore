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
#pragma once

/*
 * This file contains datastructures and prototypes for functions only to
 * be used by the internal workings of libcoucstore. If you for some reason
 * need access to them from outside the library, you should write a
 * function to give you what you need.
 */
#include "crc32.h"
#include <libcouchstore/couch_db.h>

#include <cbcrypto/symmetric.h>
#include <platform/cb_malloc.h>

#define COUCH_BLOCK_SIZE 4096

#define COUCH_DISK_VERSION_11 11
// Version 12 differs from version 11 by using the more CPU efficient
// CRC32C instead of CRC32 and was introduced in Couchbase 4.5.0
#define COUCH_DISK_VERSION_12 12
// Version 13 of the file adds a timestamp to the header
// (which the application may provide as part of commit)
#define COUCH_DISK_VERSION_13 13
// Version 14 adds position of previous header and support for encryption
#define COUCH_DISK_VERSION_14 14
// Version 15 changes the format of encrypted data chunks (random nonce,
// offset authenticated as associated data, per-segment keys). The file
// header is the same as version 14. A version 14 file opened for writing is
// upgraded to version 15 in place, in which case it contains both version 14
// and version 15 encrypted data chunks. Version 14 data is never written.
#define COUCH_DISK_VERSION_15 15
#define COUCH_DISK_VERSION_CURRENT COUCH_DISK_VERSION_15

// Conservative estimate; just for sanity check
#define MAX_DB_HEADER_SIZE 1024

// Default values for buffered IO
#define MAX_READ_BUFFERS 16
#define WRITE_BUFFER_CAPACITY (128 * 1024)
#define READ_BUFFER_CAPACITY (4 * 1024)

#define MAX_ERR_STR_LEN 250

// Previous header position is not stored in the file header (version < 14)
// or we don't want to use that offset. The value is not written to disk.
constexpr uint64_t UNKNOWN_PREV_HEADER_POS =
        std::numeric_limits<uint64_t>::max();
// Maximum 47-bit offset (max that can be stored)
// which indicates that this is the first header in the file
constexpr uint64_t NO_PREV_HEADER_POS = (1ULL << 47) - 1;

struct cb_free_deleter {
    void operator()(void* ptr) const {
        if (ptr) {
            cb_free(ptr);
        }
    }
};

struct time_purge_ctx {
    uint64_t purge_before_ts;
    uint64_t purge_before_seq;
    uint64_t max_purged_seq;
};

/* Configurations for an open file */
struct tree_file_options {
    // Flag indicating whether or not buffered IO is enabled.
    bool buf_io_enabled{true};
    // Read buffer capacity, if buffered IO is enabled.
    // Set to zero for the default value.
    uint32_t buf_io_read_unit_size{READ_BUFFER_CAPACITY};
    // Max count of read buffers, if buffered IO is enabled.
    // Set to zero for the default value.
    uint32_t buf_io_read_buffers{MAX_READ_BUFFERS};
    // Threshold of key-pointer (intermediate) node size.
    uint32_t kp_nodesize{0};
    // Threshold of key-value (leaf) node size.
    uint32_t kv_nodesize{0};
    // Automatically issue an sync() operation after every N bytes written.
    // 0 means don't automatically sync.
    uint64_t periodic_sync_bytes{0};
    /* tracing and validation options  */
    bool tracing_enabled{false};
    bool write_validation_enabled{false};
    bool mprotect_enabled{false};
};

/* Structure representing an open file; "superclass" of Db */
struct tree_file {
    tree_file() = default;

    // tree_file is like a "superclass" so it must not be copied or assigned
    tree_file(const tree_file&) = delete;
    tree_file(tree_file&&) = delete;
    tree_file& operator=(const tree_file&) = delete;
    tree_file& operator=(tree_file&&) = delete;

    couchstore_error_t close();

    ~tree_file();

    cb::crypto::SymmetricCipher& get_cipher(cs_off_t offset);

    uint64_t pos{0};
    FileOpsInterface* ops{nullptr};
    couch_file_handle handle{nullptr};
    bool handle_open{false};
    std::string path;
    couchstore_error_info_t lastError{COUCHSTORE_SUCCESS};
    crc_mode_e crc_mode{CRC_UNKNOWN};
    tree_file_options options;
    std::vector<std::unique_ptr<cb::crypto::SymmetricCipher>> ciphers;
    std::string cipher_key;
    std::string cipher_keyid;
    // used for testing
    // Size of the segments using separate keys for version 15 data chunks.
    // Must be a multiple of COUCH_BLOCK_SIZE (only changed by tests).
    uint64_t cipher_interval = 1UL << 30;
    cb::crypto::Cipher cipher_kind = cb::crypto::Cipher::None;
    // Whether version 14 data chunks may be read (set for files using
    // metadata version 0, i.e. created as or upgraded from version 14)
    bool cipher_read_legacy = false;
};

struct node_pointer {
    sized_buf key;
    uint64_t pointer;
    sized_buf reduce_value;
    uint64_t subtreesize;
};

struct db_header {
    uint8_t disk_version;
    uint64_t update_seq;
    node_pointer* by_id_root;
    node_pointer* by_seq_root;
    node_pointer* local_docs_root;
    uint64_t purge_seq;
    uint64_t purge_ptr;
    uint64_t position;
    uint64_t timestamp;
    uint64_t prev_header_pos;
    bool have_metadata_header;
    void reset() {
        cb_free(by_id_root);
        cb_free(by_seq_root);
        cb_free(local_docs_root);
        by_id_root = nullptr;
        by_seq_root = nullptr;
        local_docs_root = nullptr;
    }
};

struct Db {
    tree_file file;
    db_header header;
    int dropped;
    bool readOnly;
};

/**
 * This is the on-disk representation of the legal disk block types
 * stored at the 4k offsets within the file.
 */
enum class DiskBlockType : uint8_t { Data = 0x00, Header = 0x01, Meta = 0x02 };

/**
 * Returns a newed FileOpsInterface implementation
 * instance.
 *
 * Useful for assuming that a FileOpsInterface object
 * is heap-allocated.
 */
LIBCOUCHSTORE_API
FileOpsInterface* create_default_file_ops();

/** Opens or creates a tree_file.
    @param file  Pointer to tree_file struct to initialize.
    @param filename  Path to the file
    @param flags  POSIX open-mode flags
    @param crc_mode CRC the file should use.
    @param ops  File I/O operations to use
    @param buffered Should the file operations be
           wrapped by an IO buffer */
couchstore_error_t tree_file_open(tree_file* file,
                                  const char* filename,
                                  int openflags,
                                  crc_mode_e crc_mode,
                                  FileOpsInterface* ops,
                                  tree_file_options options);

/** Reads a chunk from the file at a given position.
    @param file The tree_file to read from
    @param pos The byte position to read from
    @param ret_ptr On success, will be set to a malloced buffer containing the
   chunk data, or to NULL if the length is zero. Caller is responsible for
   freeing this buffer! On failure, value pointed to is unaltered.
    @return The length of the chunk (zero is a valid length!), or a negative
   error code */
int pread_bin(tree_file* file, cs_off_t pos, char** ret_ptr);

/** Reads a compressed chunk from the file at a given position.
    Parameters and return value are the same as for pread_bin. */
int pread_compressed(tree_file* file, cs_off_t pos, char** ret_ptr);

/** Reads a file header from the file at a given position.
    Parameters and return value are the same as for pread_bin. */
int pread_header(tree_file* file,
                 cs_off_t pos,
                 char** ret_ptr,
                 uint32_t max_header_size);

couchstore_error_t write_header(
        tree_file* file,
        const sized_buf* buf,
        cs_off_t* pos,
        DiskBlockType blockType = DiskBlockType::Header);
couchstore_error_t db_write_header(
        Db* db, DiskBlockType block_type = DiskBlockType::Header);
couchstore_error_t db_write_buf(tree_file* file,
                                const sized_buf* buf,
                                cs_off_t* pos,
                                size_t* disk_size);
couchstore_error_t db_write_buf_compressed(tree_file* file,
                                           const sized_buf* buf,
                                           cs_off_t* pos,
                                           size_t* disk_size);
couchstore_error_t by_seq_read_docinfo(DocInfo** pInfo,
                                       const sized_buf* k,
                                       const sized_buf* v);
couchstore_error_t by_id_read_docinfo(DocInfo** pInfo,
                                      const sized_buf* k,
                                      const sized_buf* v);

extern thread_local char internal_error_string[MAX_ERR_STR_LEN];
