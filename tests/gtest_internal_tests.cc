/* -*- Mode: C++; tab-width: 4; c-basic-offset: 4; indent-tabs-mode: nil -*- */
/*
 *     Copyright 2016 Couchbase, Inc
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

/*
 * This test file is for GTest tests which test the internal API.
 *
 * This is in contrast to gtest_tests.cc which runs tests using
 * just the external API.
 */

#include <folly/portability/GTest.h>

#include "couchstoretest.h"
#include "documents.h"

#include <libcouchstore/couch_db.h>
#include <platform/dirutils.h>

#include <fmt/format.h>
#include <cstddef>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <queue>
#include <random>
#include <string_view>
#include <vector>

/**
 * Note: below internal Couchstore header files should be located
 *       at the end of all above includes. Otherwise it causes
 *       compilation failure (in file_ops.h) on Windows.
 */
#include "src/arena.h"
#include "src/couch_btree.h"
#include "src/exception.h"
#include "src/fatbuf.h"
#include "src/internal.h"
#include "src/merge_sort.h"
#include "src/node_types.h"
#include "src/reduces.h"
#include "src/stream.h"
#include "src/tree_writer.h"
#include "src/util.h"

using namespace testing;

/**
 * Corrupt the trailing header to make sure we can
 * go back to a good header in recovery mode.
 */
TEST_F(CouchstoreInternalTest, corrupt_header) {
    couchstore_error_info_t errinfo;
    DocInfo* out_info;
    cs_off_t pos;
    ssize_t written;

    /* create database and load 1 doc */
    ASSERT_EQ(COUCHSTORE_SUCCESS, open_db(COUCHSTORE_OPEN_FLAG_CREATE));
    Documents documents(1);
    documents.setDoc(0, "doc1", "oops");
    ASSERT_EQ(COUCHSTORE_SUCCESS,
              couchstore_save_documents(
                      db, documents.getDocs(), documents.getDocInfos(), 1, 0));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(db));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_close_file(db));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_free_db(db));
    db = nullptr;

    /* make sure the doc is loaded */
    ASSERT_EQ(COUCHSTORE_SUCCESS, open_db(0));
    EXPECT_EQ(COUCHSTORE_SUCCESS,
              couchstore_docinfo_by_id(db,
                                       documents.getDoc(0)->id.buf,
                                       documents.getDoc(0)->id.size,
                                       &out_info));
    Documents::checkCallback(db, out_info, &documents);
    couchstore_free_docinfo(out_info);
    out_info = nullptr;

    /* update the doc */
    documents.resetCounters();
    documents.setDoc(0, "doc1", "yikes");
    ASSERT_EQ(COUCHSTORE_SUCCESS,
              couchstore_save_documents(
                      db, documents.getDocs(), documents.getDocInfos(), 1, 0));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(db));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_close_file(db));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_free_db(db));
    db = nullptr;

    /* verify the doc changed */
    ASSERT_EQ(COUCHSTORE_SUCCESS, open_db(0));
    EXPECT_EQ(COUCHSTORE_SUCCESS,
              couchstore_docinfo_by_id(db,
                                       documents.getDoc(0)->id.buf,
                                       documents.getDoc(0)->id.size,
                                       &out_info));
    Documents::checkCallback(db, out_info, &documents);
    couchstore_free_docinfo(out_info);
    out_info = nullptr;

    /* corrupt the header block */
    pos = db->file.ops->goto_eof(&errinfo, db->file.handle);
    written = db->file.ops->pwrite(
            &errinfo, db->file.handle, "deadbeef", 8, pos - 8);
    ASSERT_EQ(written, 8);
    ASSERT_EQ(COUCHSTORE_SUCCESS,
              db->file.ops->sync(&db->file.lastError, db->file.handle));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_close_file(db));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_free_db(db));
    db = nullptr;

    // Normal mode:
    // Verify that corruption is detected.
    ASSERT_EQ(COUCHSTORE_ERROR_CHECKSUM_FAIL, open_db(0));
    std::string_view error = internal_error_string;
    EXPECT_THAT(error,
                StartsWith("Couchstore::pread_bin_internal() "
                           "Checksum fail length:84 crc:"));
    EXPECT_THAT(error, EndsWith(" pos:8193"));

    // Recovery mode:
    // Verify that the last version was invalidated and we went back to
    // the 1st version.
    ASSERT_EQ(COUCHSTORE_SUCCESS, open_db(COUCHSTORE_OPEN_RECOVERY_MODE));
    documents.resetCounters();
    documents.setDoc(0, "doc1", "oops");
    EXPECT_EQ(COUCHSTORE_SUCCESS,
              couchstore_docinfo_by_id(db,
                                       documents.getDoc(0)->id.buf,
                                       documents.getDoc(0)->id.size,
                                       &out_info));
    Documents::checkCallback(db, out_info, &documents);
    couchstore_free_docinfo(out_info);
    out_info = nullptr;

    clean_up();
}

TEST_F(CouchstoreInternalTest, undersized_header) {
    ASSERT_EQ(COUCHSTORE_SUCCESS, open_db(COUCHSTORE_OPEN_FLAG_CREATE));

    // A header payload of a single byte: a valid version, nothing else.
    char payload[1];
    payload[0] = static_cast<char>(COUCH_DISK_VERSION_13);
    sized_buf hbuf{payload, sizeof(payload)};

    cs_off_t pos = 0;
    ASSERT_EQ(COUCHSTORE_SUCCESS,
              write_header(&db->file, &hbuf, &pos, DiskBlockType::Header));

    // Reopen; the newest (crafted) header must be parsed without an
    // out-of-bounds read and rejected as corrupt.
    couchstore_close_file(db);
    couchstore_free_db(db);
    db = nullptr;

    couchstore_error_t err = open_db(0);
    EXPECT_EQ(COUCHSTORE_ERROR_CORRUPT, err)
            << "opening a db whose newest header has a payload shorter than "
               "the header struct should be rejected as corrupt";

    // open_db() does not hand back a usable db on failure; make sure the
    // fixture teardown does not touch a freed/partial handle.
    if (err != COUCHSTORE_SUCCESS) {
        db = nullptr;
    }
}

TEST_F(CouchstoreInternalTest, rewind_db_header) {
    open_db_and_populate(COUCHSTORE_OPEN_FLAG_CREATE, 200);
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(db));
    const auto lastHeader = couchstore_get_header_position(db);
    EXPECT_GT(lastHeader, COUCH_BLOCK_SIZE * 2);

    EXPECT_EQ(COUCHSTORE_SUCCESS,
              cb::couchstore::seek(*db, cb::couchstore::Direction::End));
    EXPECT_EQ(lastHeader, couchstore_get_header_position(db));
    {
        auto [status, info] =
                cb::couchstore::openDocInfo(*db, documents.getKey(0));
        EXPECT_EQ(COUCHSTORE_SUCCESS, status);
    }
    {
        InSequence s;
        EXPECT_CALL(ops, pread(_, _, _, _, 0)).Times(1);
        EXPECT_CALL(ops, pread(_, _, _, _, 1)).Times(1);
        EXPECT_CALL(ops, pread(_, _, _, _, _)).Times(1);
        EXPECT_EQ(COUCHSTORE_SUCCESS, couchstore_rewind_db_header(db));
        EXPECT_EQ(0, couchstore_get_header_position(db));
    }
    {
        auto [status, info] =
                cb::couchstore::openDocInfo(*db, documents.getKey(0));
        EXPECT_EQ(COUCHSTORE_ERROR_DOC_NOT_FOUND, status);
    }
    {
        InSequence s;
        EXPECT_CALL(ops, pread(_, _, _, _, _)).Times(0);
        auto errcode = couchstore_rewind_db_header(db);
        if (errcode == COUCHSTORE_ERROR_DB_NO_LONGER_VALID) {
            db = nullptr;
        }
        EXPECT_EQ(COUCHSTORE_ERROR_DB_NO_LONGER_VALID, errcode);
    }
}

/**
 * Test to check whether or not buffered IO configurations passed to
 * open_db() API correctly set internal file options.
 */
TEST_F(CouchstoreInternalTest, buffered_io_options)
{
    const uint32_t docsInTest = 100;
    std::string key_str, value_str;
    Documents documents(docsInTest);
    documents.generateDocs();

    for (uint64_t flags = 0; flags <= 0xff; ++flags) {
        uint32_t exp_kp_nodesize = DB_KP_CHUNK_THRESHOLD;
        uint32_t exp_kv_nodesize = DB_KV_CHUNK_THRESHOLD;

        uint32_t kp_flag = (flags >> 4) & 0xf;
        if (kp_flag) {
            exp_kp_nodesize = kp_flag * 1024;
        }
        uint32_t kv_flag = flags & 0xf;
        if (kv_flag) {
            exp_kv_nodesize = kv_flag * 1024;
        }

        ASSERT_EQ(COUCHSTORE_SUCCESS,
                  couchstore_open_db(
                        filePath.c_str(),
                        (flags << 16) | COUCHSTORE_OPEN_FLAG_CREATE,
                        &db));

        ASSERT_EQ(exp_kp_nodesize, db->file.options.kp_nodesize);
        ASSERT_EQ(exp_kv_nodesize, db->file.options.kv_nodesize);

        for (uint32_t ii = 0; ii < docsInTest; ii++) {
             ASSERT_EQ(COUCHSTORE_SUCCESS,
                       couchstore_save_document(db,
                                                documents.getDoc(ii),
                                                documents.getDocInfo(ii),
                                                0));
        }
        ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(db));

        { // Check if reading docs works correctly with given node settings.
            documents.resetCounters();
            std::vector<sized_buf> buf(docsInTest);
            for (uint32_t ii = 0; ii < docsInTest; ++ii) {
                buf[ii] = documents.getDoc(ii)->id;
            }
            SCOPED_TRACE("save_docs - doc by id (bulk)");
            ASSERT_EQ(COUCHSTORE_SUCCESS,
                      couchstore_docinfos_by_id(db,
                                                &buf[0],
                                                docsInTest,
                                                0,
                                                &Documents::docIterCheckCallback,
                                                &documents));
            EXPECT_EQ(static_cast<int>(docsInTest),
                      documents.getCallbacks());
            EXPECT_EQ(0, documents.getDeleted());
        }
        ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_close_file(db));
        ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_free_db(db));
        db = nullptr;

        remove(filePath.c_str());
    }
}

static int node_size_callback(Db* db,
                              int depth,
                              const DocInfo* docinfo,
                              uint64_t subtreeSize,
                              const sized_buf* reduceValue,
                              void* ctx) {
    auto& counts = *static_cast<std::vector<size_t>*>(ctx);
    const auto idx = gsl::narrow<size_t>(depth);
    while (counts.size() <= idx) {
        counts.push_back(0);
    }
    if (idx + 1 < counts.size()) {
        counts[idx + 1] = 0;
    }
    const auto count = ++counts[idx];
    // We may require more than 3 items for splitting
    EXPECT_LE(count, 3) << "depth: " << depth;
    return 0;
}

TEST_F(CouchstoreInternalTest, node_splitting) {
    ASSERT_EQ(COUCHSTORE_SUCCESS, open_db(COUCHSTORE_OPEN_FLAG_CREATE));
    std::string key(2000, 'a');
    LocalDoc doc;
    doc.id.buf = key.data();
    doc.id.size = key.size();
    doc.json.buf = key.data(); // Non-null needed for memcpy
    doc.json.size = 0;
    doc.deleted = 0;
    for (int ii = 12; ii--;) {
        ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_save_local_document(db, &doc));
        key.front()++;
        std::vector<size_t> ctx;
        ASSERT_EQ(COUCHSTORE_SUCCESS,
                  couchstore_walk_local_tree(
                          db, nullptr, 0, node_size_callback, &ctx));
    }
}

typedef ParameterisedFileOpsErrorInjectionTest PreadPwriteReturnTest;

/**
 * Test to verify pread returning fewer bytes than passed in
 * is handled for buffered and unbuffered case.
 */
TEST_P(PreadPwriteReturnTest, CheckLessPreadReturn) {
    const uint32_t docsInTest = 100;
    open_db_and_populate(COUCHSTORE_OPEN_FLAG_CREATE, docsInTest);
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(db));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_close_file(db));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_free_db(db));
    db = nullptr;

    // Open with the requested option
    ASSERT_EQ(COUCHSTORE_SUCCESS,
              couchstore_open_db_ex(
                      filePath.c_str(),
                      (GetParam() ? 0 : COUCHSTORE_OPEN_FLAG_UNBUFFERED) |
                              COUCHSTORE_OPEN_FLAG_RDONLY,
                      {},
                      &ops,
                      &db));

    // Make pread read a random byte count
    std::minstd_rand rng{1};
    EXPECT_CALL(ops, pread(_, _, _, _, _))
            .WillRepeatedly(
                    Invoke([this, &rng](couchstore_error_info_t* errinfo,
                                        couch_file_handle handle,
                                        void* buf,
                                        size_t nbytes,
                                        cs_off_t offset) -> ssize_t {
                        auto rv = rng();
                        if (nbytes != 0) {
                            nbytes = rv % nbytes + 1;
                        }
                        return ops.get_wrapped()->pread(
                                errinfo, handle, buf, nbytes, offset);
                    }));

    // Check docs
    documents.resetCounters();
    std::vector<sized_buf> buf(docsInTest);
    for (uint32_t ii = 0; ii < docsInTest; ++ii) {
        buf[ii] = documents.getDoc(ii)->id;
    }
    ASSERT_EQ(COUCHSTORE_SUCCESS,
              couchstore_docinfos_by_id(db,
                                        &buf[0],
                                        docsInTest,
                                        0,
                                        &Documents::docIterCheckCallback,
                                        &documents));
    EXPECT_EQ(static_cast<int>(docsInTest), documents.getCallbacks());
}

/**
 * Test to verify pwrite returning fewer bytes than passed in
 * is handled for buffered and unbuffered case.
 */
TEST_P(PreadPwriteReturnTest, CheckLessPwriteReturn) {
    remove(filePath.c_str());

    const uint32_t docsInTest = 100;
    std::string key_str, value_str;
    Documents documents(docsInTest);
    bool buffered = GetParam();

    for (uint32_t ii = 0; ii < docsInTest; ii++) {
        key_str = "doc" + std::to_string(ii);
        value_str = "test_doc_body:" + std::to_string(ii);
        documents.setDoc(ii, key_str, value_str);
    }

    // open with the requested option
    ASSERT_EQ(COUCHSTORE_SUCCESS,
              couchstore_open_db_ex(filePath.c_str(),
                                    buffered ? COUCHSTORE_OPEN_FLAG_CREATE:
                                    COUCHSTORE_OPEN_FLAG_CREATE | COUCHSTORE_OPEN_FLAG_UNBUFFERED,
                                    {}, &ops, &db));

    // make pwrite return 0 some times and write a random byte count other times
    std::minstd_rand rng{1};
    EXPECT_CALL(ops, pwrite(_, _, _, _, _))
            .WillRepeatedly(
                    Invoke([this, &rng](couchstore_error_info_t* errinfo,
                                        couch_file_handle handle,
                                        const void* buf,
                                        size_t nbytes,
                                        cs_off_t offset) -> ssize_t {
                        auto rv = rng();
                        if (nbytes != 0) {
                            if (rv % 5 == 0) {
                                nbytes = 0;
                            } else {
                                nbytes = rv % nbytes + 1;
                            }
                        }
                        return ops.get_wrapped()->pwrite(
                                errinfo, handle, buf, nbytes, offset);
                    }));

    // add a doc and commit to trigger pwrite more times
    for (uint32_t ii = 0; ii < docsInTest; ii++) {
        ASSERT_EQ(COUCHSTORE_SUCCESS,
                  couchstore_save_document(db,
                                           documents.getDoc(ii),
                                           documents.getDocInfo(ii),
                                           0));
        ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(db));
    }
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_close_file(db));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_free_db(db));

    // Check docs.
    ASSERT_EQ(COUCHSTORE_SUCCESS, open_db(COUCHSTORE_OPEN_FLAG_CREATE));
    documents.resetCounters();
    std::vector<sized_buf> buf(docsInTest);
    for (uint32_t ii = 0; ii < docsInTest; ++ii) {
        buf[ii] = documents.getDoc(ii)->id;
    }
    ASSERT_EQ(COUCHSTORE_SUCCESS,
              couchstore_docinfos_by_id(db,
                                        &buf[0],
                                        docsInTest,
                                        0,
                                        &Documents::docIterCheckCallback,
                                        &documents));
    EXPECT_EQ(static_cast<int>(docsInTest),
              documents.getCallbacks());
}

INSTANTIATE_TEST_SUITE_P(Parameterised,
                         PreadPwriteReturnTest,
                         ::testing::Values(false, true),
                         ::testing::PrintToStringParamName());
/**
 * Test to check whether or not custom B+tree node size passed to
 * open_db() API correctly set internal file options.
 */
TEST_F(CouchstoreInternalTest, custom_btree_node_size)
{
    const uint32_t docsInTest = 100;
    std::string key_str, value_str;
    Documents documents(docsInTest);
    for (uint32_t ii = 0; ii < docsInTest; ii++) {
        key_str = "doc" + std::to_string(ii);
        value_str = "{\"test_doc_index\":" + std::to_string(ii) + "}";
        documents.setDoc(ii, key_str, value_str);
    }

    ASSERT_EQ(COUCHSTORE_SUCCESS,
              couchstore_open_db(filePath.c_str(),
                                 COUCHSTORE_OPEN_FLAG_CREATE, &db));

    for (uint32_t ii = 0; ii < docsInTest; ii++) {
         ASSERT_EQ(COUCHSTORE_SUCCESS,
                   couchstore_save_document(db,
                                            documents.getDoc(ii),
                                            documents.getDocInfo(ii),
                                            0));
    }

    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(db));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_close_file(db));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_free_db(db));
    db = nullptr;

    for (uint64_t flags = 0; flags <= 0xff; ++flags) {
        uint32_t exp_unit_size = READ_BUFFER_CAPACITY;
        uint32_t exp_buffers = MAX_READ_BUFFERS;

        uint32_t unit_index = (flags >> 4) & 0xf;
        if (unit_index) {
            // unit_index    1     2     3     4     ...   15
            // unit size     1KB   2KB   4KB   8KB   ...   16MB
            exp_unit_size = 1024 * (1 << (unit_index -1));
        }
        uint32_t count_index = flags & 0xf;
        if (count_index) {
            // count_index   1     2     3     4     ...   15
            // # buffers     8     16    32    64    ...   128K
            exp_buffers = 8 * (1 << (count_index-1));
        }

        ASSERT_EQ(COUCHSTORE_SUCCESS,
                  couchstore_open_db(filePath.c_str(), flags << 8, &db));

        ASSERT_EQ(exp_buffers, db->file.options.buf_io_read_buffers);
        ASSERT_EQ(exp_unit_size, db->file.options.buf_io_read_unit_size);

        { // Check if reading docs works correctly with given buffer settings.
            documents.resetCounters();
            std::vector<sized_buf> buf(docsInTest);
            for (uint32_t ii = 0; ii < docsInTest; ++ii) {
                buf[ii] = documents.getDoc(ii)->id;
            }
            SCOPED_TRACE("save_docs - doc by id (bulk)");
            ASSERT_EQ(COUCHSTORE_SUCCESS,
                      couchstore_docinfos_by_id(db,
                                                &buf[0],
                                                docsInTest,
                                                0,
                                                &Documents::docIterCheckCallback,
                                                &documents));
            EXPECT_EQ(static_cast<int>(docsInTest),
                      documents.getCallbacks());
            EXPECT_EQ(0, documents.getDeleted());
        }

        ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_close_file(db));
        ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_free_db(db));
        db = nullptr;
    }
}

struct corrupted_btree_node_cb_param {
    void reset() {
        last_doc_bp = 0;
        num_called = 0;
    }

    uint64_t last_doc_bp{0};
    size_t num_called{0};
};

int corrupted_btree_node_cb(Db *db, DocInfo *info, void *ctx) {
    corrupted_btree_node_cb_param* param =
            reinterpret_cast<corrupted_btree_node_cb_param*>(ctx);
    if (param->last_doc_bp < info->bp) {
        param->last_doc_bp = info->bp;
    }
    param->num_called++;
    return 0;
}

/**
 * Test to check whether or not B+tree corrupted node is well tolerated.
 */
TEST_F(CouchstoreInternalTest, corrupted_btree_node)
{
    remove(filePath.c_str());

    const uint32_t docsInTest = 100;
    std::string key_str, value_str;
    Documents documents(docsInTest);

    for (uint32_t ii = 0; ii < docsInTest; ii++) {
        key_str = "doc" + std::to_string(ii);
        value_str = "test_doc_body:" + std::to_string(ii);
        documents.setDoc(ii, key_str, value_str);
    }

    // Save docs.
    ASSERT_EQ(COUCHSTORE_SUCCESS, open_db(COUCHSTORE_OPEN_FLAG_CREATE));
    ASSERT_EQ(COUCHSTORE_SUCCESS,
              couchstore_save_documents(db, documents.getDocs(),
                                        documents.getDocInfos(),
                                        docsInTest, 0));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(db));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_close_file(db));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_free_db(db));

    // Check docs.
    ASSERT_EQ(COUCHSTORE_SUCCESS, open_db(COUCHSTORE_OPEN_FLAG_CREATE));
    documents.resetCounters();
    std::vector<sized_buf> buf(docsInTest);
    for (uint32_t ii = 0; ii < docsInTest; ++ii) {
        buf[ii] = documents.getDoc(ii)->id;
    }
    corrupted_btree_node_cb_param param;
    ASSERT_EQ(COUCHSTORE_SUCCESS,
              couchstore_docinfos_by_id(db,
                                        &buf[0],
                                        docsInTest,
                                        0,
                                        corrupted_btree_node_cb,
                                        &param));
    ASSERT_EQ(docsInTest, param.num_called);

    couchstore_error_info_t errinfo;
    // Inject corruption into one of B+tree nodes
    // (located at right next to the last doc).
    db->file.ops->pwrite(&errinfo, db->file.handle,
                         "corruption", 10, param.last_doc_bp+32);

    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_close_file(db));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_free_db(db));

    ASSERT_EQ(COUCHSTORE_SUCCESS, open_db(COUCHSTORE_OPEN_FLAG_CREATE));
    param.reset();
    // Should fail.
    ASSERT_NE(COUCHSTORE_SUCCESS,
              couchstore_docinfos_by_id(db,
                                        &buf[0],
                                        docsInTest,
                                        0,
                                        corrupted_btree_node_cb,
                                        &param));
    // Without TOLERATE flag: should not retrieve any docs.
    ASSERT_EQ(static_cast<size_t>(0), param.num_called);

    auto error = cb::couchstore::getLastInternalError();
    EXPECT_THAT(
            error,
            StartsWith(
                    "'Couchstore::pread_bin_internal() Checksum fail length:"));
    EXPECT_THAT(error, EndsWith(" pos:2438'"));

    param.reset();
    // Should fail.
    ASSERT_NE(COUCHSTORE_SUCCESS,
              couchstore_docinfos_by_id(db,
                                        &buf[0],
                                        docsInTest,
                                        COUCHSTORE_TOLERATE_CORRUPTION,
                                        corrupted_btree_node_cb,
                                        &param));

    // With TOLERATE flag: should retrieve some docs,
    // the number should be: '0 < # docs < docsInTest'.
    ASSERT_LT(static_cast<size_t>(0), param.num_called);
    ASSERT_GT(docsInTest, param.num_called);

    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_close_file(db));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_free_db(db));

    db = nullptr;
}

TEST_F(CouchstoreInternalTest, corrupted_btree_node_empty) {
    const int count = 20;
    open_db_and_populate(COUCHSTORE_OPEN_FLAG_CREATE, count);

    std::vector<sized_buf> docs(count);
    for (int ii = 0; ii < count; ++ii) {
        docs[ii] = documents.getDoc(ii)->id;
    }

    corrupted_btree_node_cb_param param;
    ASSERT_EQ(COUCHSTORE_SUCCESS,
              couchstore_docinfos_by_id(db,
                                        docs.data(),
                                        count,
                                        0,
                                        corrupted_btree_node_cb,
                                        &param));

    sized_buf buf;
    db->file.pos = param.last_doc_bp + 18;
    ASSERT_EQ(COUCHSTORE_SUCCESS,
              db_write_buf_compressed(&db->file, &buf, nullptr, nullptr));

    EXPECT_EQ(COUCHSTORE_ERROR_CORRUPT,
              couchstore_docinfos_by_id(db,
                                        docs.data(),
                                        count,
                                        0,
                                        corrupted_btree_node_cb,
                                        &param));

    EXPECT_THAT(cb::couchstore::getLastInternalError(),
                StartsWith("'btree_lookup_inner: (nodebuflen > 0) "
                           "check failed on line "));
}

TEST_F(CouchstoreInternalTest, changes_count_undersized_kp_value) {
    open_db_and_populate(COUCHSTORE_OPEN_FLAG_CREATE, 3);
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(db));

    ASSERT_NE(nullptr, db->header.by_seq_root);
    // For a handful of documents the by_seq tree is a single leaf node;
    // point the crafted KP entry at it so the (buggy) recursion succeeds.
    const uint64_t realRoot = db->header.by_seq_root->pointer;

    // Build a KP node containing a single key/value pair whose value is
    // too short to hold raw_node_pointer + raw_by_seq_reduce (19 bytes).
    char node[1 + sizeof(raw_kv_length) + 6 /*key*/ + 6 /*value*/] = {};
    node[0] = KP_NODE;
    *reinterpret_cast<raw_kv_length*>(node + 1) = encode_kv_length(6, 6);

    // Key: a 6-byte sequence number that falls within the query range.
    encode_raw48(1,
                 reinterpret_cast<raw_48*>(node + 1 + sizeof(raw_kv_length)));
    // Value: only the 6-byte pointer field, aimed at the real leaf node.
    encode_raw48(
            realRoot,
            reinterpret_cast<raw_48*>(node + 1 + sizeof(raw_kv_length) + 6));

    sized_buf nodebuf{node, sizeof(node)};
    cs_off_t corruptPos = 0;
    ASSERT_EQ(
            COUCHSTORE_SUCCESS,
            db_write_buf_compressed(&db->file, &nodebuf, &corruptPos, nullptr));

    // Redirect the by_seq root at the crafted (corrupt) KP node.
    db->header.by_seq_root->pointer = static_cast<uint64_t>(corruptPos);

    uint64_t count = 0;
    couchstore_error_t err = couchstore_changes_count(db, 0, 1000, &count);
    EXPECT_EQ(COUCHSTORE_ERROR_CORRUPT, err)
            << "couchstore_changes_count should reject a KP value smaller "
               "than sizeof(raw_node_pointer) + sizeof(raw_by_seq_reduce)";
}

TEST_F(CouchstoreInternalTest, changes_since_oversized_idsize) {
    open_db_and_populate(COUCHSTORE_OPEN_FLAG_CREATE, 3);
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(db));

    ASSERT_NE(nullptr, db->header.by_seq_root);

    // Build a by_seq leaf node holding a single key/value pair. The value is a
    // raw_seq_index_value followed by two bytes of trailing data, but its
    // packed sizes field claims a 200-byte id.
    //
    // by_seq_read_docinfo() derives rev_meta.size as
    // (v->size - sizeof(raw_seq_index_value)) - idsize, which underflows to
    // ~SIZE_MAX when idsize exceeds the trailing data. The id and rev_meta
    // sizes then cancel out in couchstore_alloc_docinfo()'s allocation size,
    // so the allocation succeeds at the smaller size and the id memcpy writes
    // (idsize - trailing) bytes past the end of it.
    constexpr uint32_t claimedIdSize = 200;
    constexpr size_t trailingBytes = 2;
    constexpr size_t keyLen = sizeof(raw_by_seq_key);
    constexpr size_t valueLen = sizeof(raw_seq_index_value) + trailingBytes;
    char node[1 + sizeof(raw_kv_length) + keyLen + valueLen] = {};
    node[0] = KV_NODE;
    *reinterpret_cast<raw_kv_length*>(node + 1) =
            encode_kv_length(keyLen, valueLen);

    // Key: a 6-byte sequence number that falls within the query range.
    char* key = node + 1 + sizeof(raw_kv_length);
    encode_raw48(1, reinterpret_cast<raw_48*>(key));

    auto* value = reinterpret_cast<raw_seq_index_value*>(key + keyLen);
    value->sizes = encode_kv_length(claimedIdSize, 0);

    sized_buf nodebuf{node, sizeof(node)};
    cs_off_t corruptPos = 0;
    ASSERT_EQ(
            COUCHSTORE_SUCCESS,
            db_write_buf_compressed(&db->file, &nodebuf, &corruptPos, nullptr));

    // Redirect the by_seq root at the crafted (corrupt) leaf node.
    db->header.by_seq_root->pointer = static_cast<uint64_t>(corruptPos);

    size_t callbackCount = 0;
    auto callback = [](Db*, DocInfo*, void* ctx) -> int {
        ++*static_cast<size_t*>(ctx);
        return 0;
    };
    EXPECT_EQ(COUCHSTORE_ERROR_CORRUPT,
              couchstore_changes_since(db, 0, 0, callback, &callbackCount))
            << "couchstore_changes_since should reject a by_seq value whose "
               "idsize exceeds the data following raw_seq_index_value";
    EXPECT_EQ(0, callbackCount);
}

/**
 * Test for couch_dbck tool.
 */
TEST_F(CouchstoreInternalTest, couch_dbck)
{
    remove(filePath.c_str());

    const uint32_t docsInTest = 100;
    std::string key_str, value_str;
    Documents documents(docsInTest);

    ASSERT_EQ(COUCHSTORE_SUCCESS, open_db(COUCHSTORE_OPEN_FLAG_CREATE));

    // Save docs (1st commit).
    for (uint32_t ii = 0; ii < docsInTest; ii++) {
        key_str = "doc" + std::to_string(ii);
        value_str = "test_doc_body:" + std::to_string(ii);
        documents.setDoc(ii, key_str, value_str);
    }

    ASSERT_EQ(COUCHSTORE_SUCCESS,
              couchstore_save_documents(db, documents.getDocs(),
                                        documents.getDocInfos(),
                                        docsInTest, 0));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(db));

    // Save docs (2nd commit).
    for (uint32_t ii = 0; ii < docsInTest; ii++) {
        key_str = "doc" + std::to_string(ii);
        value_str = "test_doc_body_ver2:" + std::to_string(ii);
        documents.setDoc(ii, key_str, value_str);
    }

    ASSERT_EQ(COUCHSTORE_SUCCESS,
              couchstore_save_documents(db, documents.getDocs(),
                                        documents.getDocInfos(),
                                        docsInTest, 0));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(db));

    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_close_file(db));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_free_db(db));

    // Check docs.
    ASSERT_EQ(COUCHSTORE_SUCCESS, open_db(COUCHSTORE_OPEN_FLAG_CREATE));
    documents.resetCounters();
    std::vector<sized_buf> buf(docsInTest);
    for (uint32_t ii = 0; ii < docsInTest; ++ii) {
        buf[ii] = documents.getDoc(ii)->id;
    }
    corrupted_btree_node_cb_param param;
    ASSERT_EQ(COUCHSTORE_SUCCESS,
              couchstore_docinfos_by_id(db,
                                        &buf[0],
                                        docsInTest,
                                        0,
                                        corrupted_btree_node_cb,
                                        &param));
    ASSERT_EQ(docsInTest, param.num_called);

    couchstore_error_info_t errinfo;
    // Inject corruption into one of seq-tree nodes
    // (located at next to id-tree root).
    db->file.ops->pwrite(&errinfo, db->file.handle,
                         "corruption", 10, db->header.by_id_root->pointer+200);

    // Inject corruption into the last doc.
    db->file.ops->pwrite(&errinfo, db->file.handle,
                         "corruption", 10, param.last_doc_bp);

    // Close and reopen.
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_close_file(db));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_free_db(db));
    ASSERT_EQ(COUCHSTORE_SUCCESS, open_db(COUCHSTORE_OPEN_FLAG_CREATE));

    std::vector<uint64_t> seq_nums(docsInTest);
    for (uint32_t ii = 0; ii < docsInTest; ++ii) {
        seq_nums[ii] = docsInTest + ii + 1;
    }

    // Should fail.
    param.reset();
    ASSERT_NE(COUCHSTORE_SUCCESS,
              couchstore_docinfos_by_sequence(
                      db,
                      &seq_nums[0],
                      docsInTest,
                      COUCHSTORE_TOLERATE_CORRUPTION,
                      corrupted_btree_node_cb,
                      &param));
    // Some docs should be lost.
    ASSERT_GT(docsInTest, param.num_called);

    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_close_file(db));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_free_db(db));

    std::string cmd;
#ifdef _MSC_VER
    cmd = "couch_dbck --stale ";
#else
    cmd = "./couch_dbck --stale ";
#endif
    cmd += filePath;
    ASSERT_EQ(0, system(cmd.c_str()));

    // Open recovered file.
    std::string recovered_file = filePath + ".recovered";
    ASSERT_EQ(COUCHSTORE_SUCCESS,
              couchstore_open_db(recovered_file.c_str(),
                                 COUCHSTORE_OPEN_FLAG_RDONLY, &db));

    // All docs should be retrieved.
    param.reset();
    ASSERT_EQ(COUCHSTORE_SUCCESS,
              couchstore_docinfos_by_id(db,
                                        &buf[0],
                                        docsInTest,
                                        0,
                                        corrupted_btree_node_cb,
                                        &param));
    ASSERT_EQ(docsInTest, param.num_called);

    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_close_file(db));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_free_db(db));

    remove(recovered_file.c_str());

    db = nullptr;
}

/**
 * Verifies that couchstore_open fails if EXCL is specifies without CREAT
 */
TEST_F(CouchstoreInternalTest, OpenFails_EXCL) {
    ASSERT_FALSE(cb::io::isFile(filePath));
    EXPECT_EQ(COUCHSTORE_ERROR_INVALID_ARGUMENTS,
              couchstore_open_db(
                      filePath.c_str(), COUCHSTORE_OPEN_FLAG_EXCL, &db));
    EXPECT_FALSE(cb::io::isFile(filePath));
}

TEST_F(CouchstoreInternalTest, OpenFails_FileAlreadyExists) {
    ASSERT_FALSE(cb::io::isFile(filePath));

    // Create the file
    const auto flags = COUCHSTORE_OPEN_FLAG_CREATE | COUCHSTORE_OPEN_FLAG_EXCL;
    EXPECT_EQ(COUCHSTORE_SUCCESS,
              couchstore_open_db(filePath.c_str(), flags, &db));
    EXPECT_TRUE(cb::io::isFile(filePath));

    // Try to create it again
    EXPECT_EQ(COUCHSTORE_ERROR_OPEN_FILE,
              couchstore_open_db(filePath.c_str(), flags, &db));
#ifdef WIN32
    EXPECT_EQ(ERROR_FILE_EXISTS, GetLastError());
#else
    EXPECT_EQ(EEXIST, errno);
#endif
}

/**
 * Verifies that compaction will not open an existing target file
 */
TEST_F(CouchstoreInternalTest, CompactFails_FileAlreadyExists) {
    ASSERT_EQ(COUCHSTORE_SUCCESS,
              couchstore_open_db(
                      compactPath.c_str(), COUCHSTORE_OPEN_FLAG_CREATE, &db));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_close_file(db));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_free_db(db));
    db = nullptr;
    ASSERT_TRUE(cb::io::isFile(compactPath));

    ASSERT_EQ(COUCHSTORE_SUCCESS,
              couchstore_open_db(
                      filePath.c_str(), COUCHSTORE_OPEN_FLAG_CREATE, &db));

    EXPECT_EQ(COUCHSTORE_ERROR_OPEN_FILE,
              couchstore_compact_db(db, compactPath.c_str()));
    EXPECT_TRUE(cb::io::isFile(compactPath));
#ifdef WIN32
    EXPECT_EQ(ERROR_FILE_EXISTS, GetLastError());
#else
    EXPECT_EQ(EEXIST, errno);
#endif
}

class CouchstoreMetadataTest : public CouchstoreInternalTest,
                               public ::testing::WithParamInterface<size_t> {};

TEST_P(CouchstoreMetadataTest, Metadata) {
    const std::string keyId(GetParam(), 'i');
    auto encryptionKeyCB = [&keyId](std::string_view) {
        return std::make_shared<cb::crypto::KeyDerivationKey>(
                keyId, cb::crypto::Cipher::AES_256_GCM, std::string(32, 'k'));
    };

    if (GetParam() == 0 || GetParam() > UINT8_MAX) {
        ASSERT_EQ(COUCHSTORE_ERROR_INVALID_ARGUMENTS,
                  couchstore_open_db_ex(filePath.c_str(),
                                        COUCHSTORE_OPEN_FLAG_CREATE,
                                        encryptionKeyCB,
                                        couchstore_get_default_file_ops(),
                                        &db));
        return;
    }

    ASSERT_EQ(COUCHSTORE_SUCCESS,
              couchstore_open_db_ex(filePath.c_str(),
                                    COUCHSTORE_OPEN_FLAG_CREATE,
                                    encryptionKeyCB,
                                    couchstore_get_default_file_ops(),
                                    &db));
    ASSERT_EQ(keyId, cb::couchstore::getEncryptionKeyId(*db));

    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_close_file(db));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_free_db(db));

    ASSERT_EQ(COUCHSTORE_SUCCESS,
              couchstore_open_db_ex(filePath.c_str(),
                                    COUCHSTORE_OPEN_FLAG_RDONLY,
                                    encryptionKeyCB,
                                    couchstore_get_default_file_ops(),
                                    &db));
    ASSERT_EQ(keyId, cb::couchstore::getEncryptionKeyId(*db));
}

/**
 * Tests for the encrypted data chunk format: reading and upgrading
 * version 14 files in place, and properties of version 15 chunks.
 *
 * Each test starts with filePath holding a copy of
 * tests/data/v14_encrypted.couch, which was written by a version 14 only build of
 * couchstore (before version 15 was introduced), using metadata version 0
 * and the key in encryptionKeyCB. It contains doc0..doc19 with values
 * "value of <id>", committed in two batches (doc0..doc9, then doc10..doc19).
 */
class CouchstoreEncryptedFormatTest : public CouchstoreInternalTest {
protected:
    static constexpr int fixtureDocs = 20;

    void SetUp() override {
        CouchstoreInternalTest::SetUp();
        std::filesystem::copy_file(
                COUCHSTORE_TEST_DATA_DIR "/v14_encrypted.couch",
                filePath,
                std::filesystem::copy_options::overwrite_existing);
    }

    couchstore_error_t open(couchstore_open_flags flags) {
        return couchstore_open_db_ex(filePath.c_str(),
                                     flags,
                                     encryptionKeyCB,
                                     couchstore_get_default_file_ops(),
                                     &db);
    }

    void close() {
        ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_close_file(db));
        ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_free_db(db));
        db = nullptr;
    }

    void save(const std::string& id, bool commit = true) {
        Documents documents(1);
        documents.setDoc(0, id, "value of " + id);
        ASSERT_EQ(COUCHSTORE_SUCCESS,
                  couchstore_save_documents(db,
                                            documents.getDocs(),
                                            documents.getDocInfos(),
                                            1,
                                            0));
        if (commit) {
            ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(db));
        }
    }

    couchstore_error_t read(const std::string& id) {
        Doc* doc = nullptr;
        auto err = couchstore_open_document(
                db, id.data(), id.size(), &doc, DECOMPRESS_DOC_BODIES);
        if (err == COUCHSTORE_SUCCESS) {
            EXPECT_EQ("value of " + id,
                      std::string_view(doc->data.buf, doc->data.size));
            couchstore_free_document(doc);
        }
        return err;
    }

    void readFixtureDocs() {
        for (int ii = 0; ii < fixtureDocs; ++ii) {
            EXPECT_EQ(COUCHSTORE_SUCCESS, read("doc" + std::to_string(ii)));
        }
    }

    std::function<cb::crypto::SharedKeyDerivationKey(std::string_view)>
            encryptionKeyCB = [](std::string_view) {
                return std::make_shared<cb::crypto::KeyDerivationKey>(
                        "MyKeyId",
                        cb::crypto::Cipher::AES_256_GCM,
                        std::string(32, 'k'),
                        cb::crypto::KeyDerivationMethod::NoDerivation);
            };

    /**
     * MB-75428: file-based rebalance copies a vBucket file to another node,
     * after which both copies are appended to. The first chunk each copy
     * writes after the copy starts at the same offset. Check, without using
     * the key, that the two chunks are not encrypted with the same
     * keystream: XOR the ciphertexts at that offset and compare with the
     * XOR of the plaintexts.
     *
     * filePath must hold a closed, committed file.
     */
    void checkCopiesDoNotShareKeystream() {
        const auto pos = std::filesystem::file_size(filePath);
        const auto copyPath = filePath + ".copy";
        std::filesystem::copy_file(
                filePath,
                copyPath,
                std::filesystem::copy_options::overwrite_existing);

        // Each copy appends a different uncompressed body: 16 x 'a' vs
        // 16 x 'b'
        constexpr size_t bodySize = 16;
        std::string keystreamXor(bodySize, '\0');
        for (const auto& [path, fill] :
             {std::pair{filePath, 'a'}, std::pair{copyPath, 'b'}}) {
            Db* handle = nullptr;
            ASSERT_EQ(COUCHSTORE_SUCCESS,
                      couchstore_open_db_ex(path.c_str(),
                                            0,
                                            encryptionKeyCB,
                                            couchstore_get_default_file_ops(),
                                            &handle));
            Documents documents(1);
            documents.setDoc(0, "doc", std::string(bodySize, fill));
            ASSERT_EQ(COUCHSTORE_SUCCESS,
                      couchstore_save_document(handle,
                                               documents.getDoc(0),
                                               documents.getDocInfo(0),
                                               0));
            ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(handle));
            ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_close_file(handle));
            ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_free_db(handle));

            // The body is the first chunk written after the copy, at pos:
            // 32-bit length followed by the ciphertext (for version 15
            // chunks the MAC and nonce follow the ciphertext, for version
            // 14 chunks the MAC does).
            const auto ciphertextPos = pos + sizeof(uint32_t);
            // Couchstore inserts a marker byte at every block boundary, so
            // the bytes read must not cross one
            ASSERT_LE(ciphertextPos % COUCH_BLOCK_SIZE + bodySize,
                      COUCH_BLOCK_SIZE)
                    << "body at " << pos << " crosses a block boundary";
            std::ifstream file(path, std::ios::binary);
            file.seekg(ciphertextPos);
            std::string ciphertext(bodySize, '\0');
            file.read(ciphertext.data(), ciphertext.size());
            ASSERT_TRUE(file.good()) << path;
            for (size_t ii = 0; ii < ciphertext.size(); ++ii) {
                keystreamXor[ii] ^= ciphertext[ii];
            }
        }
        EXPECT_NE(std::string(bodySize, 'a' ^ 'b'), keystreamXor)
                << "ciphertext XOR at offset " << pos
                << " equals plaintext XOR: same key and nonce";
        std::filesystem::remove(copyPath);
    }
};

TEST_F(CouchstoreEncryptedFormatTest, ReadV14File) {
    ASSERT_EQ(COUCHSTORE_SUCCESS, open(COUCHSTORE_OPEN_FLAG_RDONLY));
    EXPECT_EQ(COUCH_DISK_VERSION_14, db->header.disk_version);
    EXPECT_TRUE(db->file.cipher_read_legacy);
    readFixtureDocs();
}

TEST_F(CouchstoreEncryptedFormatTest, StaysV14UntilCommit) {
    // Writing without committing leaves the file at version 14
    ASSERT_EQ(COUCHSTORE_SUCCESS, open(0));
    EXPECT_EQ(COUCH_DISK_VERSION_14, db->header.disk_version);
    save("uncommitted", false);
    close();

    ASSERT_EQ(COUCHSTORE_SUCCESS, open(COUCHSTORE_OPEN_FLAG_RDONLY));
    EXPECT_EQ(COUCH_DISK_VERSION_14, db->header.disk_version);
    readFixtureDocs();
    EXPECT_EQ(COUCHSTORE_ERROR_DOC_NOT_FOUND, read("uncommitted"));
}

TEST_F(CouchstoreEncryptedFormatTest, UpgradeV14ToV15MidFile) {
    ASSERT_EQ(COUCHSTORE_SUCCESS, open(0));
    readFixtureDocs();
    save("v15");
    EXPECT_EQ(COUCH_DISK_VERSION_15, db->header.disk_version);
    close();

    ASSERT_EQ(COUCHSTORE_SUCCESS, open(COUCHSTORE_OPEN_FLAG_RDONLY));
    EXPECT_EQ(COUCH_DISK_VERSION_15, db->header.disk_version);
    EXPECT_TRUE(db->file.cipher_read_legacy);
    readFixtureDocs();
    EXPECT_EQ(COUCHSTORE_SUCCESS, read("v15"));

    // Verify that the documents really are in different chunk formats:
    // with legacy reads disabled only the version 15 chunk can be read.
    db->file.cipher_read_legacy = false;
    EXPECT_EQ(COUCHSTORE_SUCCESS, read("v15"));
    EXPECT_EQ(COUCHSTORE_ERROR_CORRUPT, read("doc0"));
}

TEST_F(CouchstoreEncryptedFormatTest, RewindAfterUpgradeKeepsV15) {
    ASSERT_EQ(COUCHSTORE_SUCCESS, open(0));
    save("v15");
    // Rewinding loads the last version 14 header
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_rewind_db_header(db));
    EXPECT_EQ(COUCH_DISK_VERSION_14, db->header.disk_version);
    // Data written after the rewind is still version 15, so the header
    // written must be version 15
    save("v15_after_rewind");
    EXPECT_EQ(COUCH_DISK_VERSION_15, db->header.disk_version);
    close();

    ASSERT_EQ(COUCHSTORE_SUCCESS, open(COUCHSTORE_OPEN_FLAG_RDONLY));
    EXPECT_EQ(COUCH_DISK_VERSION_15, db->header.disk_version);
    readFixtureDocs();
    EXPECT_EQ(COUCHSTORE_SUCCESS, read("v15_after_rewind"));
    EXPECT_EQ(COUCHSTORE_ERROR_DOC_NOT_FOUND, read("v15"));
}

TEST_F(CouchstoreEncryptedFormatTest, NewFileIsV15) {
    std::filesystem::remove(filePath);
    ASSERT_EQ(COUCHSTORE_SUCCESS, open(COUCHSTORE_OPEN_FLAG_CREATE));
    EXPECT_EQ(COUCH_DISK_VERSION_15, db->header.disk_version);
    // Use a small segment size to exercise multiple segment keys
    db->file.cipher_interval = COUCH_BLOCK_SIZE;
    for (int ii = 0; ii < 200; ++ii) {
        save("doc" + std::to_string(ii), false);
    }
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(db));
    EXPECT_LT(2, db->file.ciphers.size());
    close();

    ASSERT_EQ(COUCHSTORE_SUCCESS, open(COUCHSTORE_OPEN_FLAG_RDONLY));
    db->file.cipher_interval = COUCH_BLOCK_SIZE;
    for (int ii = 0; ii < 200; ++ii) {
        EXPECT_EQ(COUCHSTORE_SUCCESS, read("doc" + std::to_string(ii)));
    }
}

/// The file-based rebalance scenario after upgrading: a version 14 file
/// that has not been written to since is copied, then both copies append.
TEST_F(CouchstoreEncryptedFormatTest, CopiedV14FileAppendsDoNotShareKeystream) {
    checkCopiesDoNotShareKeystream();
}

TEST_F(CouchstoreEncryptedFormatTest, CopiedV15FileAppendsDoNotShareKeystream) {
    std::filesystem::remove(filePath);
    ASSERT_EQ(COUCHSTORE_SUCCESS, open(COUCHSTORE_OPEN_FLAG_CREATE));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(db));
    close();
    checkCopiesDoNotShareKeystream();
}

TEST_F(CouchstoreEncryptedFormatTest, SegmentsUseDifferentKeys) {
    std::filesystem::remove(filePath);
    ASSERT_EQ(COUCHSTORE_SUCCESS, open(COUCHSTORE_OPEN_FLAG_CREATE));
    db->file.cipher_interval = COUCH_BLOCK_SIZE;
    const int numDocs = 200;
    for (int ii = 0; ii < numDocs; ++ii) {
        save("doc" + std::to_string(ii), false);
    }
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(db));

    // Collect the offsets of the document bodies
    std::vector<std::pair<std::string, cs_off_t>> bodies;
    for (int ii = 0; ii < numDocs; ++ii) {
        const auto id = "doc" + std::to_string(ii);
        DocInfo* info = nullptr;
        ASSERT_EQ(COUCHSTORE_SUCCESS,
                  couchstore_docinfo_by_id(db, id.data(), id.size(), &info));
        bodies.emplace_back(id, info->bp);
        couchstore_free_docinfo(info);
    }

    // Swap the keys of the first two segments containing bodies. If each
    // segment uses its own key, bodies in those two segments must fail MAC
    // verification, while all other bodies are still readable.
    const uint64_t segA = bodies.front().second / COUCH_BLOCK_SIZE;
    const uint64_t segB = segA + 1;
    ASSERT_LT(segB, bodies.back().second / COUCH_BLOCK_SIZE);
    db->file.ciphers.clear();
    db->file.get_cipher(segA * COUCH_BLOCK_SIZE);
    db->file.get_cipher(segB * COUCH_BLOCK_SIZE);
    std::swap(db->file.ciphers.at(segA + 1), db->file.ciphers.at(segB + 1));
    int swapped = 0;
    int unaffected = 0;
    for (const auto& [id, bp] : bodies) {
        const uint64_t seg = bp / COUCH_BLOCK_SIZE;
        char* buf = nullptr;
        const int len = pread_bin(&db->file, bp, &buf);
        if (seg == segA || seg == segB) {
            ++swapped;
            EXPECT_EQ(COUCHSTORE_ERROR_CHECKSUM_FAIL, len) << id;
        } else {
            ++unaffected;
            ASSERT_LT(0, len) << id;
            EXPECT_EQ("value of " + id, std::string_view(buf, len));
        }
        cb_free(buf);
    }
    EXPECT_LT(0, swapped);
    EXPECT_LT(0, unaffected);

    // With the correct keys all bodies can be read again
    db->file.ciphers.clear();
    for (const auto& [id, bp] : bodies) {
        char* buf = nullptr;
        const int len = pread_bin(&db->file, bp, &buf);
        ASSERT_LT(0, len) << id;
        EXPECT_EQ("value of " + id, std::string_view(buf, len));
        cb_free(buf);
    }
}

INSTANTIATE_TEST_SUITE_P(Parameterised, CouchstoreMetadataTest,
                         ::testing::Values(0, 1, 127, 128, 255, 256),
                         ::testing::PrintToStringParamName());

/**
 * Tests for automatic periodic sync() functionality.
 *
 * TODO: Currently just the argument parsing and calling to enable sync via
 * set_period_sync() is tested; no testing is performed of /if/ the extra
 * sync() calls are made as the Mock FileOps operates "in front" of the real
 * Posix/Windows file ops, and hence when those classes make extra sync
 * calls they are not recorded by the Mock. Ideally we'd have a way of mocking
 * the low-level fdatasync() method.
 */
class CouchstorePeriodicSyncTest : public CouchstoreInternalTest {
};

/**
 * Test that default behaviour is off.
 */
TEST_F(CouchstorePeriodicSyncTest, Off)
{
    EXPECT_CALL(ops, set_periodic_sync(_, _)).Times(0);

    ASSERT_EQ(COUCHSTORE_SUCCESS, open_db(COUCHSTORE_OPEN_FLAG_CREATE));
    EXPECT_EQ(0, db->file.options.periodic_sync_bytes);

    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_close_file(db));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_free_db(db));
    db = nullptr;

    remove(filePath.c_str());
}

/**
 * Test that periodic sync can enabled (to 1KB).
 */
TEST_F(CouchstorePeriodicSyncTest, Enable1KB)
{
    EXPECT_CALL(ops, set_periodic_sync(_, 1024)).Times(1);

    couchstore_open_flags flags = (1 << 24) | COUCHSTORE_OPEN_FLAG_CREATE;
    ASSERT_EQ(COUCHSTORE_SUCCESS, open_db(flags));
    EXPECT_EQ(1024, db->file.options.periodic_sync_bytes);
}

/**
 * Test that periodic sync can enabled (to 1MB).
 */
TEST_F(CouchstorePeriodicSyncTest, Enable1MB)
{
    EXPECT_CALL(ops, set_periodic_sync(_, 1024 * 1024)).Times(1);

    couchstore_open_flags flags = (11 << 24) | COUCHSTORE_OPEN_FLAG_CREATE;
    ASSERT_EQ(COUCHSTORE_SUCCESS, open_db(flags));
    EXPECT_EQ(1024 * 1024, db->file.options.periodic_sync_bytes);
}

/**
 * Test that periodic sync can enabled (to maximum of 1TB)
 */
TEST_F(CouchstorePeriodicSyncTest, EnableMaximum)
{
    EXPECT_CALL(ops, set_periodic_sync(_, 1024ull * 1024 * 1024 * 1024))
            .Times(1);

    couchstore_open_flags flags = (0x1f << 24) | COUCHSTORE_OPEN_FLAG_CREATE;
    ASSERT_EQ(COUCHSTORE_SUCCESS, open_db(flags));
    EXPECT_EQ(1024ull * 1024 * 1024 * 1024, db->file.options.periodic_sync_bytes);
}

/**
 * Tests whether the unbuffered file ops flag actually
 * prevents the buffered file operations from being used.
 */
TEST_F(CouchstoreInternalTest, unbuffered_fileops) {
    ASSERT_EQ(COUCHSTORE_SUCCESS,
              couchstore_open_db_ex(filePath.c_str(),
                                    COUCHSTORE_OPEN_FLAG_CREATE |
                                            COUCHSTORE_OPEN_FLAG_UNBUFFERED,
                                    {},
                                    couchstore_get_default_file_ops(),
                                    &db));
    EXPECT_EQ(db->file.ops, couchstore_get_default_file_ops());
}

TEST_F(FileOpsErrorInjectionTest, dbopen_fileopen_fail) {
    EXPECT_CALL(ops, open(_, _, _, _)).WillOnce(Return(COUCHSTORE_ERROR_OPEN_FILE));
    EXPECT_EQ(COUCHSTORE_ERROR_OPEN_FILE, open_db(COUCHSTORE_OPEN_FLAG_CREATE));
}

TEST_F(FileOpsErrorInjectionTest, dbopen_filegoto_eof_fail) {
    EXPECT_CALL(ops, goto_eof(_, _)).WillOnce(Return(-1));
    EXPECT_CALL(ops, pread(_, _, _, _, _)).Times(0);
    EXPECT_EQ(COUCHSTORE_ERROR_OPEN_FILE, open_db(COUCHSTORE_OPEN_FLAG_CREATE));
}

/**
 * Test to check whether or not B+tree corrupted node is well tolerated.
 */
TEST_F(CouchstoreInternalTest, corrupted_btree_node2)
{
    remove(filePath.c_str());

    const uint32_t docsInTest = 100;
    std::string key_str, value_str;
    Documents documents(docsInTest);
    uint32_t size = htonl(0 | 0x80000000);
    uint32_t crc32 = htonl(0);
    char info[4 + 4];

    // Write the header's block header
    memcpy(&info[0], &size, 4);
    memcpy(&info[4], &crc32, 4);

    for (uint32_t ii = 0; ii < docsInTest; ii++) {
        key_str = "doc" + std::to_string(ii);
        value_str = "test_doc_body:" + std::to_string(ii);
        documents.setDoc(ii, key_str, value_str);
    }

    // Save docs.
    ASSERT_EQ(COUCHSTORE_SUCCESS, open_db(COUCHSTORE_OPEN_FLAG_CREATE));
    ASSERT_EQ(COUCHSTORE_SUCCESS,
              couchstore_save_documents(db, documents.getDocs(),
                                        documents.getDocInfos(),
                                        docsInTest, 0));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(db));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_close_file(db));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_free_db(db));

    // Check docs.
    ASSERT_EQ(COUCHSTORE_SUCCESS, open_db(COUCHSTORE_OPEN_FLAG_CREATE));
    documents.resetCounters();
    std::vector<sized_buf> buf(docsInTest);
    for (uint32_t ii = 0; ii < docsInTest; ++ii) {
        buf[ii] = documents.getDoc(ii)->id;
    }
    corrupted_btree_node_cb_param param;
    ASSERT_EQ(COUCHSTORE_SUCCESS,
              couchstore_docinfos_by_id(db,
                                        &buf[0],
                                        docsInTest,
                                        0,
                                        corrupted_btree_node_cb,
                                        &param));
    ASSERT_EQ(docsInTest, param.num_called);

    couchstore_error_info_t errinfo;
    // Inject corruption into one of B+tree nodes length by making it 0.

    db->file.ops->pwrite(&errinfo, db->file.handle,
                         &info, sizeof(info), param.last_doc_bp+24);

    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_close_file(db));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_free_db(db));

    ASSERT_EQ(COUCHSTORE_SUCCESS, open_db(COUCHSTORE_OPEN_FLAG_CREATE));
    param.reset();
    // Should fail.
    ASSERT_NE(COUCHSTORE_SUCCESS,
              couchstore_docinfos_by_id(db,
                                        &buf[0],
                                        docsInTest,
                                        0,
                                        corrupted_btree_node_cb,
                                        &param));
    // Without TOLERATE flag: should not retrieve any docs.
    ASSERT_EQ(static_cast<size_t>(0), param.num_called);

    param.reset();
    // Should fail.
    ASSERT_NE(COUCHSTORE_SUCCESS,
              couchstore_docinfos_by_id(db,
                                        &buf[0],
                                        docsInTest,
                                        COUCHSTORE_TOLERATE_CORRUPTION,
                                        corrupted_btree_node_cb,
                                        &param));

    // With TOLERATE flag: should retrieve some docs,
    // the number should be: '0 < # docs < docsInTest'.
    ASSERT_LT(static_cast<size_t>(0), param.num_called);
    ASSERT_GT(docsInTest, param.num_called);

    ASSERT_EQ(
            "'Couchstore::pread_compressed() Invalid compressed buffer "
            "length:0 pos:" +
                    std::to_string(param.last_doc_bp + 24) + "'",
            cb::couchstore::getLastInternalError());

    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_close_file(db));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_free_db(db));

    db = nullptr;
}
/**
 * This is a parameterised test which injects errors on specific
 * calls to the file ops object.
 *
 * In this example pwrite(..) is set up to pass through to a
 * non-mock implementation of FileOpsInterface for the first
 * `GetParam()` # of calls, then to inject an error on the
 * `GetParam() + 1` call.
 *
 * For this example GetParam() will be the range of values from
 * 0 to 1 (i.e. {0}) as creating a new file only performs a single
 * (vectored) write. Therefore pwrite(..) will return a
 * COUCHSTORE_ERROR_WRITE on the 1st call.
 */
typedef ParameterisedFileOpsErrorInjectionTest NewOpenWrite;
TEST_P(NewOpenWrite, fail) {
    InSequence s;

    EXPECT_CALL(ops, pwrite(_, _, _, _, _)).Times(GetParam());
    EXPECT_CALL(ops, pwrite(_, _, _, _, _)).WillOnce(Return(COUCHSTORE_ERROR_WRITE));
    EXPECT_EQ(COUCHSTORE_ERROR_WRITE, open_db(COUCHSTORE_OPEN_FLAG_CREATE));
}
INSTANTIATE_TEST_SUITE_P(Parameterised,
                         NewOpenWrite,
                         ::testing::Range(0, 1),
                         ::testing::PrintToStringParamName());

TEST_F(FileOpsErrorInjectionTest, dbdropfile_fileclose_fail) {
    ASSERT_EQ(COUCHSTORE_SUCCESS, open_db(COUCHSTORE_OPEN_FLAG_CREATE));
    {
        InSequence s;
        EXPECT_CALL(ops, close(_, _)).WillOnce(Invoke(
            [this](couchstore_error_info_t* errinfo, couch_file_handle handle) {
            // We need to actually close the file otherwise we'll get
            // a file handle leak and Windows won't be able to reopen
            // a file with the same name.
            ops.get_wrapped()->close(errinfo, handle);
            return COUCHSTORE_ERROR_WRITE;
        }));
        EXPECT_EQ(COUCHSTORE_ERROR_WRITE, couchstore_close_file(db));
    }
}

typedef ParameterisedFileOpsErrorInjectionTest SaveDocsWrite;
TEST_P(SaveDocsWrite, fail) {
    ASSERT_EQ(COUCHSTORE_SUCCESS, open_db(COUCHSTORE_OPEN_FLAG_CREATE));
    const size_t docCount = 1;
    documents = Documents(docCount);
    documents.generateDocs();
    {
        InSequence s;
        EXPECT_CALL(ops, pwrite(_, _, _, _, _)).Times(GetParam());
        EXPECT_CALL(ops, pwrite(_, _, _, _, _)).WillOnce(Return(COUCHSTORE_ERROR_WRITE));
        EXPECT_EQ(COUCHSTORE_ERROR_WRITE,
                  couchstore_save_documents(db, documents.getDocs(),
                                            documents.getDocInfos(), docCount, 0));
    }
}
INSTANTIATE_TEST_SUITE_P(Parameterised,
                         SaveDocsWrite,
                         ::testing::Range(0, 3),
                         ::testing::PrintToStringParamName());

typedef ParameterisedFileOpsErrorInjectionTest CommitSync;
TEST_P(CommitSync, fail) {
    open_db_and_populate(COUCHSTORE_OPEN_FLAG_CREATE, 1);
    {
        InSequence s;
        EXPECT_CALL(ops, sync(_, _)).Times(GetParam());
        EXPECT_CALL(ops, sync(_, _)).WillOnce(Return(COUCHSTORE_ERROR_WRITE));
        EXPECT_EQ(COUCHSTORE_ERROR_WRITE, couchstore_commit(db));
    }
}
INSTANTIATE_TEST_SUITE_P(Parameterised, CommitSync,
                        ::testing::Range(0, 2),
                        ::testing::PrintToStringParamName());

typedef ParameterisedFileOpsErrorInjectionTest CommitWrite;
TEST_P(CommitWrite, fail) {
    open_db_and_populate(COUCHSTORE_OPEN_FLAG_CREATE, 1);
    {
        InSequence s;
        EXPECT_CALL(ops, pwrite(_, _, _, _, _)).Times(GetParam());
        EXPECT_CALL(ops, pwrite(_, _, _, _, _))
                .WillOnce(Return(COUCHSTORE_ERROR_WRITE));
        EXPECT_EQ(COUCHSTORE_ERROR_WRITE, couchstore_commit(db));
    }
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_close_file(db));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_free_db(db));
    db = nullptr;
    ASSERT_EQ(COUCHSTORE_SUCCESS, open_db(0));
    // Expect rollback to empty db
    EXPECT_EQ(0, cb::couchstore::getHeader(*db).docCount);
    EXPECT_EQ(COUCHSTORE_ERROR_DOC_NOT_FOUND,
              couchstore_docinfo_by_id(db,
                                       documents.getDocInfo(0)->id.buf,
                                       documents.getDocInfo(0)->id.size,
                                       &info));
}
INSTANTIATE_TEST_SUITE_P(Parameterised,
                         CommitWrite,
                         ::testing::Range(0, 2),
                         ::testing::PrintToStringParamName());

typedef ParameterisedFileOpsErrorInjectionTest SaveDocWrite;
TEST_P(SaveDocWrite, fail) {
    ASSERT_EQ(COUCHSTORE_SUCCESS, open_db(COUCHSTORE_OPEN_FLAG_CREATE));
    Documents documents(1);
    documents.generateDocs();
    {
        InSequence s;
        EXPECT_CALL(ops, pwrite(_, _, _, _, _)).Times(GetParam());
        EXPECT_CALL(ops, pwrite(_, _, _, _, _)).WillOnce(Return(COUCHSTORE_ERROR_WRITE));
        EXPECT_EQ(COUCHSTORE_ERROR_WRITE,
                  couchstore_save_document(db, documents.getDoc(0),
                                           documents.getDocInfo(0), 0));
    }
}
INSTANTIATE_TEST_SUITE_P(Parameterised,
                         SaveDocWrite,
                         ::testing::Range(0, 3),
                         ::testing::PrintToStringParamName());

typedef ParameterisedFileOpsErrorInjectionTest DocInfoById;
TEST_P(DocInfoById, fail) {
    open_db_and_populate(COUCHSTORE_OPEN_FLAG_CREATE, 10);
    EXPECT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(db));
    {
        InSequence s;
        EXPECT_CALL(ops, pread(_, _, _, _, _)).Times(GetParam());
        EXPECT_CALL(ops, pread(_, _, _, _, _)).WillOnce(Return(COUCHSTORE_ERROR_READ));
        EXPECT_EQ(COUCHSTORE_ERROR_READ,
                  couchstore_docinfo_by_id(db, documents.getDocInfo(0)->id.buf,
                                           documents.getDocInfo(0)->id.size,
                                           &info));

    }
}
INSTANTIATE_TEST_SUITE_P(Parameterised, DocInfoById,
                        ::testing::Range(0, 2),
                        ::testing::PrintToStringParamName());

typedef ParameterisedFileOpsErrorInjectionTest DocInfoBySeq;
TEST_P(DocInfoBySeq, fail) {
    open_db_and_populate(COUCHSTORE_OPEN_FLAG_CREATE, 10);
    EXPECT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(db));
    couchstore_docinfo_by_id(db, documents.getDocInfo(0)->id.buf,
                             documents.getDocInfo(0)->id.size, &info);
    {
        InSequence s;
        EXPECT_CALL(ops, pread(_, _, _, _, _)).Times(GetParam());
        EXPECT_CALL(ops, pread(_, _, _, _, _)).WillOnce(Return(COUCHSTORE_ERROR_READ));
        EXPECT_EQ(COUCHSTORE_ERROR_READ,
                  couchstore_docinfo_by_sequence(db, info->db_seq, &info));

    }
    couchstore_free_docinfo(info);
}
INSTANTIATE_TEST_SUITE_P(Parameterised, DocInfoBySeq,
                        ::testing::Range(0, 2),
                        ::testing::PrintToStringParamName());

typedef ParameterisedFileOpsErrorInjectionTest OpenDocRead;
TEST_P(OpenDocRead, fail) {
    open_db_and_populate(COUCHSTORE_OPEN_FLAG_CREATE, 10);
    EXPECT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(db));
    {
        InSequence s;
        EXPECT_CALL(ops, pread(_, _, _, _, _)).Times(GetParam());
        EXPECT_CALL(ops, pread(_, _, _, _, _)).WillOnce(Return(COUCHSTORE_ERROR_READ));
        EXPECT_EQ(COUCHSTORE_ERROR_READ,
                  couchstore_open_document(db, documents.getDocInfo(0)->id.buf,
                                           documents.getDocInfo(0)->id.size,
                                           &doc, DECOMPRESS_DOC_BODIES));
    }
}
INSTANTIATE_TEST_SUITE_P(Parameterised, OpenDocRead,
                        ::testing::Range(0, 2),
                        ::testing::PrintToStringParamName());

typedef ParameterisedFileOpsErrorInjectionTest DocByInfoRead;
TEST_P(DocByInfoRead, fail) {
    open_db_and_populate(COUCHSTORE_OPEN_FLAG_CREATE, 10);
    EXPECT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(db));
    couchstore_docinfo_by_id(db, documents.getDocInfo(0)->id.buf,
                             documents.getDocInfo(0)->id.size, &info);
    {
        InSequence s;
        EXPECT_CALL(ops, pread(_, _, _, _, _)).Times(GetParam());
        EXPECT_CALL(ops, pread(_, _, _, _, _)).WillOnce(Return(COUCHSTORE_ERROR_READ));
        EXPECT_EQ(COUCHSTORE_ERROR_READ,
                  couchstore_open_doc_with_docinfo(db, info, &doc, DECOMPRESS_DOC_BODIES));

    }
    couchstore_free_docinfo(info);
}
INSTANTIATE_TEST_SUITE_P(Parameterised, DocByInfoRead,
                        ::testing::Range(0, 2),
                        ::testing::PrintToStringParamName());

static int changes_callback(Db *db, DocInfo *docinfo, void *ctx) {
    return 0;
}

typedef ParameterisedFileOpsErrorInjectionTest ChangesSinceRead;
TEST_P(ChangesSinceRead, fail) {
    open_db_and_populate(COUCHSTORE_OPEN_FLAG_CREATE, 10);
    EXPECT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(db));
    couchstore_docinfo_by_id(db, documents.getDocInfo(0)->id.buf,
                             documents.getDocInfo(0)->id.size, &info);
    {
        InSequence s;
        EXPECT_CALL(ops, pread(_, _, _, _, _)).Times(GetParam());
        EXPECT_CALL(ops, pread(_, _, _, _, _)).WillOnce(Return(COUCHSTORE_ERROR_READ));
        EXPECT_EQ(COUCHSTORE_ERROR_READ,
                  couchstore_changes_since(db, info->db_seq, 0,
                                           changes_callback, nullptr));

    }
    couchstore_free_docinfo(info);
}
INSTANTIATE_TEST_SUITE_P(Parameterised, ChangesSinceRead,
                        ::testing::Range(0, 2),
                        ::testing::PrintToStringParamName());

typedef ParameterisedFileOpsErrorInjectionTest AllDocsRead;
TEST_P(AllDocsRead, fail) {
    open_db_and_populate(COUCHSTORE_OPEN_FLAG_CREATE, 10);
    EXPECT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(db));
    couchstore_docinfo_by_id(db, documents.getDocInfo(0)->id.buf,
                             documents.getDocInfo(0)->id.size, &info);
    {
        InSequence s;
        EXPECT_CALL(ops, pread(_, _, _, _, _)).Times(GetParam());
        EXPECT_CALL(ops, pread(_, _, _, _, _)).WillOnce(Return(COUCHSTORE_ERROR_READ));
        EXPECT_EQ(COUCHSTORE_ERROR_READ,
                  couchstore_all_docs(db, nullptr, 0,
                                      changes_callback, nullptr));

    }
    couchstore_free_docinfo(info);
}
INSTANTIATE_TEST_SUITE_P(Parameterised, AllDocsRead,
                        ::testing::Range(0, 2),
                        ::testing::PrintToStringParamName());

typedef ParameterisedFileOpsErrorInjectionTest DocInfosByIdRead;
TEST_P(DocInfosByIdRead, fail) {
    open_db_and_populate(COUCHSTORE_OPEN_FLAG_CREATE, 10);
    EXPECT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(db));

    {
        InSequence s;
        EXPECT_CALL(ops, pread(_, _, _, _, _)).Times(GetParam());
        EXPECT_CALL(ops, pread(_, _, _, _, _)).WillOnce(Return(COUCHSTORE_ERROR_READ));
        EXPECT_EQ(COUCHSTORE_ERROR_READ,
                  couchstore_docinfos_by_id(db, &documents.getDocInfo(0)->id,
                                            1, 0, changes_callback, nullptr));

    }
}
INSTANTIATE_TEST_SUITE_P(Parameterised, DocInfosByIdRead,
                        ::testing::Range(0, 2),
                        ::testing::PrintToStringParamName());

typedef ParameterisedFileOpsErrorInjectionTest DocInfosBySeqRead;
TEST_P(DocInfosBySeqRead, fail) {
    open_db_and_populate(COUCHSTORE_OPEN_FLAG_CREATE, 10);
    EXPECT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(db));
    couchstore_docinfo_by_id(db, documents.getDocInfo(0)->id.buf,
                             documents.getDocInfo(0)->id.size, &info);
    {
        InSequence s;
        EXPECT_CALL(ops, pread(_, _, _, _, _)).Times(GetParam());
        EXPECT_CALL(ops, pread(_, _, _, _, _)).WillOnce(Return(COUCHSTORE_ERROR_READ));
        EXPECT_EQ(COUCHSTORE_ERROR_READ,
                  couchstore_docinfos_by_sequence(db, &info->db_seq, 1, 0,
                                                  changes_callback, nullptr));

    }
    couchstore_free_docinfo(info);
}
INSTANTIATE_TEST_SUITE_P(Parameterised, DocInfosBySeqRead,
                        ::testing::Range(0, 2),
                        ::testing::PrintToStringParamName());

static int tree_walk_callback(Db *db, int depth, const DocInfo* doc_info,
                       uint64_t subtree_size, const sized_buf* reduce_value,
                       void *ctx) {
    return 0;
}

typedef ParameterisedFileOpsErrorInjectionTest WalkIdTreeRead;
TEST_P(WalkIdTreeRead, fail) {
    open_db_and_populate(COUCHSTORE_OPEN_FLAG_CREATE, 10);
    EXPECT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(db));
    couchstore_docinfo_by_id(db, documents.getDocInfo(0)->id.buf,
                             documents.getDocInfo(0)->id.size, &info);
    {
        InSequence s;
        EXPECT_CALL(ops, pread(_, _, _, _, _)).Times(GetParam());
        EXPECT_CALL(ops, pread(_, _, _, _, _)).WillOnce(Return(COUCHSTORE_ERROR_READ));
        EXPECT_EQ(COUCHSTORE_ERROR_READ,
                  couchstore_walk_id_tree(db, nullptr, 0,
                                          tree_walk_callback, nullptr));

    }
    couchstore_free_docinfo(info);
}
INSTANTIATE_TEST_SUITE_P(Parameterised, WalkIdTreeRead,
                        ::testing::Range(0, 2),
                        ::testing::PrintToStringParamName());

typedef ParameterisedFileOpsErrorInjectionTest WalkSeqTreeRead;
TEST_P(WalkSeqTreeRead, fail) {
    open_db_and_populate(COUCHSTORE_OPEN_FLAG_CREATE, 10);
    EXPECT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(db));
    couchstore_docinfo_by_id(db, documents.getDocInfo(0)->id.buf,
                             documents.getDocInfo(0)->id.size, &info);
    {
        InSequence s;
        EXPECT_CALL(ops, pread(_, _, _, _, _)).Times(GetParam());
        EXPECT_CALL(ops, pread(_, _, _, _, _)).WillOnce(Return(COUCHSTORE_ERROR_READ));
        EXPECT_EQ(COUCHSTORE_ERROR_READ,
                  couchstore_walk_seq_tree(db, 0, 0,
                                           tree_walk_callback, nullptr));

    }
    couchstore_free_docinfo(info);
}
INSTANTIATE_TEST_SUITE_P(Parameterised, WalkSeqTreeRead,
                        ::testing::Range(0, 2),
                        ::testing::PrintToStringParamName());

typedef ParameterisedFileOpsErrorInjectionTest LocalDocFileWrite;
TEST_P(LocalDocFileWrite, fail) {
    ASSERT_EQ(COUCHSTORE_SUCCESS, open_db(COUCHSTORE_OPEN_FLAG_CREATE));
    std::string id("Hello");
    std::string json("\"World\"");
    LocalDoc doc(create_local_doc(id, json));

    {
        InSequence s;
        EXPECT_CALL(ops, pwrite(_, _, _, _, _)).Times(GetParam());
        EXPECT_CALL(ops, pwrite(_, _, _, _, _)).WillOnce(Return(COUCHSTORE_ERROR_WRITE));
        EXPECT_EQ(COUCHSTORE_ERROR_WRITE, couchstore_save_local_document(db, &doc));
    }
}
INSTANTIATE_TEST_SUITE_P(Parameterised,
                         LocalDocFileWrite,
                         ::testing::Range(0, 1),
                         ::testing::PrintToStringParamName());

typedef ParameterisedFileOpsErrorInjectionTest LocalDocFileRead;
TEST_P(LocalDocFileRead, fail) {
    ASSERT_EQ(COUCHSTORE_SUCCESS, open_db(COUCHSTORE_OPEN_FLAG_CREATE));

    std::string id("Hello");
    std::string json("\"World\"");
    LocalDoc doc(create_local_doc(id, json));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_save_local_document(db, &doc));

    {
        InSequence s;
        EXPECT_CALL(ops, pread(_, _, _, _, _)).Times(GetParam());
        EXPECT_CALL(ops, pread(_, _, _, _, _)).WillOnce(Return(COUCHSTORE_ERROR_READ));
        LocalDoc* ldoc;
        EXPECT_EQ(COUCHSTORE_ERROR_READ,
                  couchstore_open_local_document(db, &id[0],
                                                 strlen(&id[0]), &ldoc));
    }
}
INSTANTIATE_TEST_SUITE_P(Parameterised, LocalDocFileRead,
                        ::testing::Range(0, 2),
                        ::testing::PrintToStringParamName());

typedef ParameterisedFileOpsErrorInjectionTest CompactSourceRead;

TEST_P(CompactSourceRead, fail) {
    open_db_and_populate(COUCHSTORE_OPEN_FLAG_CREATE, 1);
    {
        InSequence s;
        EXPECT_CALL(ops, pread(_, _, _, _, _)).Times(GetParam());
        EXPECT_CALL(ops, pread(_, _, _, _, _)).WillOnce(Return(COUCHSTORE_ERROR_READ));
        EXPECT_EQ(COUCHSTORE_ERROR_READ,
                  couchstore_compact_db_ex(db,
                                           compactPath.c_str(),
                                           COUCHSTORE_COMPACT_FLAG_UNBUFFERED,
                                           {},
                                           nullptr,
                                           nullptr,
                                           nullptr,
                                           &ops));
    }
}

TEST_P(CompactSourceRead, corrupt) {
    open_db_and_populate(COUCHSTORE_OPEN_FLAG_CREATE, 1);
    {
        InSequence s;
        EXPECT_CALL(ops, pread(_, _, _, _, _)).Times(GetParam());
        EXPECT_CALL(ops, pread(_, _, _, _, _))
                .WillOnce(Invoke([this](couchstore_error_info_t* errinfo,
                                        couch_file_handle handle,
                                        void* buf,
                                        size_t nbytes,
                                        cs_off_t offset) -> ssize_t {
                    if (nbytes <= 8) {
                        // Potential chunk header, so corruption won't be
                        // detected immediately
                        return COUCHSTORE_ERROR_CHECKSUM_FAIL;
                    }
                    auto ret = ops.get_wrapped()->pread(
                            errinfo, handle, buf, nbytes, offset);
                    static_cast<uint8_t*>(buf)[nbytes - 1] ^= 1;
                    return ret;
                }));
        EXPECT_EQ(COUCHSTORE_ERROR_CHECKSUM_FAIL,
                  couchstore_compact_db_ex(db,
                                           compactPath.c_str(),
                                           COUCHSTORE_COMPACT_FLAG_UNBUFFERED,
                                           {},
                                           nullptr,
                                           nullptr,
                                           nullptr,
                                           &ops));
    }
}

INSTANTIATE_TEST_SUITE_P(Parameterised,
                         CompactSourceRead,
                         ::testing::Range(0, 10),
                         ::testing::PrintToStringParamName());

typedef ParameterisedFileOpsErrorInjectionTest CompactTargetWrite;
TEST_P(CompactTargetWrite, fail) {
    open_db_and_populate(COUCHSTORE_OPEN_FLAG_CREATE, 1);
    {
        InSequence s;
        EXPECT_CALL(ops, pwrite(_, _, _, _, _)).Times(GetParam());
        EXPECT_CALL(ops, pwrite(_, _, _, _, _)).WillOnce(Return(COUCHSTORE_ERROR_WRITE));
        EXPECT_EQ(COUCHSTORE_ERROR_WRITE,
                  couchstore_compact_db_ex(db,
                                           compactPath.c_str(),
                                           COUCHSTORE_COMPACT_FLAG_UNBUFFERED,
                                           {},
                                           nullptr,
                                           nullptr,
                                           nullptr,
                                           &ops));
    }
}
INSTANTIATE_TEST_SUITE_P(Parameterised,
                         CompactTargetWrite,
                         ::testing::Range(0, 10),
                         ::testing::PrintToStringParamName());

enum class BaseStream { File, FileOps };

static std::string_view format_as(BaseStream value) {
    return (value == BaseStream::File) ? "File" : "FileOps";
}

enum class StreamWrapper { None, Checksum, Encryption };

static std::string_view format_as(StreamWrapper value) {
    switch (value) {
    case StreamWrapper::None:
        return "None";
    case StreamWrapper::Checksum:
        return "Checksum";
    case StreamWrapper::Encryption:
        return "Encryption";
    }
    return {};
}

static std::string format_as(const std::tuple<BaseStream, StreamWrapper>& val) {
    return fmt::format("{}_{}", std::get<0>(val), std::get<1>(val));
}

class StreamTest : public ::testing::Test,
                   public ::testing::WithParamInterface<
                           std::tuple<BaseStream, StreamWrapper>> {
protected:
    void SetUp() override {
        path = fmt::format("{}.stream", GetParam());
        const auto& [base, wrapper] = GetParam();
        if (base == BaseStream::File) {
            stream = cb::couchstore::make_file_stream(path, "w+b");
        } else {
            stream = cb::couchstore::make_fileops_stream(
                    path, errinfo, *ops, O_RDWR | O_CREAT);
        }
        if (wrapper == StreamWrapper::Checksum) {
            stream = cb::couchstore::make_checksum_stream(std::move(stream), 8);
        } else if (wrapper == StreamWrapper::Encryption) {
            stream = cb::couchstore::make_encrypted_stream(
                    std::move(stream),
                    cb::crypto::SymmetricCipher::create(
                            cb::crypto::Cipher::AES_256_GCM,
                            std::string(32, 'k')),
                    8);
        }
    }

    void TearDown() override {
        stream.reset();
        if (!path.empty()) {
            std::filesystem::remove(path);
        }
    }

    std::unique_ptr<cb::couchstore::Stream> stream;
    std::filesystem::path path;
    couchstore_error_info_t errinfo;
    FileOpsInterface* ops = couchstore_get_default_file_ops();
};

TEST_P(StreamTest, ReadWrite) {
    for (auto ii = 5; ii--;) {
        stream->write("hello");
    }
    std::string buf;
    buf.resize(11);
    stream->seek_begin();
    stream->read(buf);
    EXPECT_EQ("hellohelloh", buf);

    buf.resize(6);
    stream->read(buf);
    EXPECT_EQ("ellohe", buf);

    stream->seek_end();
    stream->write({"bye", 3});

    buf.resize(28);
    stream->seek_begin();
    EXPECT_TRUE(stream->read(buf));
    EXPECT_EQ("hellohellohellohellohellobye", buf);

    buf.resize(1);
    EXPECT_FALSE(stream->read(buf));
}

INSTANTIATE_TEST_SUITE_P(
        Parameterised,
        StreamTest,
        ::testing::Combine(::testing::Values(BaseStream::File,
                                             BaseStream::FileOps),
                           ::testing::Values(StreamWrapper::None,
                                             StreamWrapper::Checksum,
                                             StreamWrapper::Encryption)),
        [](const auto& testInfo) { return format_as(testInfo.param); });

template <typename Element>
class TestQueue {
public:
    std::optional<Element> pop() {
        EXPECT_TRUE(has_rewound);
        if (queue.empty()) {
            return {};
        }
        auto ret = std::move(queue.front());
        queue.pop();
        return ret;
    }

    void push(Element elem) {
        EXPECT_FALSE(has_rewound);
        queue.push(std::move(elem));
    }

    void rewind() {
        has_rewound = true;
    }

protected:
    std::queue<Element> queue;
    bool has_rewound = false;
};

class MergeSortTest : public ::testing::Test,
                      public ::testing::WithParamInterface<int> {};

TEST_P(MergeSortTest, Int) {
    TestQueue<int> source;
    unsigned char r = 1;
    for (auto ii = GetParam(); ii--;) {
        source.push(r);
        r = r * 37 + 1;
    }

    auto sorted = cb::couchstore::merge_sort<int>(
            123,
            std::move(source),
            []() { return TestQueue<int>(); },
            [](auto& queue) { return queue.pop(); },
            [](auto& queue, int elem) { queue.push(elem); },
            [](auto& queue) { queue.rewind(); });

    int prev = -1;
    size_t count = 0;
    while (auto elem = sorted.pop()) {
        ASSERT_GE(*elem, prev);
        prev = *elem;
        ++count;
    }
    EXPECT_EQ(GetParam(), count);
}

INSTANTIATE_TEST_SUITE_P(Parameterised,
                         MergeSortTest,
                         ::testing::Values(122, 123, 124, 123 * 8, 1000),
                         ::testing::PrintToStringParamName());

class MockTreeWriter : public cb::couchstore::TreeWriter {
public:
    using TreeWriter::cipher;
    using TreeWriter::read_record;
    using TreeWriter::rewind;
    using TreeWriter::stream;
};

class TreeWriterTest : public ::testing::Test {
protected:
    void SetUp() override {
        treeWriter = std::make_unique<MockTreeWriter>();
    }

    void TearDown() override {
        if (treeWriter) {
            treeWriter->close();
            treeWriter.reset();
        }
        remove(filePath);
        remove(fileCopyPath);
    }

    void open() {
        ASSERT_EQ(COUCHSTORE_SUCCESS,
                  treeWriter->open(filePath,
                                   &errinfo,
                                   fileOps,
                                   false,
                                   nullptr,
                                   nullptr,
                                   nullptr,
                                   nullptr));
    }

    void openCopy() {
        ASSERT_EQ(COUCHSTORE_SUCCESS,
                  treeWriter->open(fileCopyPath,
                                   &errinfo,
                                   fileOps,
                                   true,
                                   nullptr,
                                   nullptr,
                                   nullptr,
                                   nullptr));
    }

    void populate() {
        for (size_t ii = 0; ii < 128; ++ii) {
            auto key = std::to_string(ii ^ 41);
            auto value = "value" + key;
            ASSERT_EQ(COUCHSTORE_SUCCESS,
                      treeWriter->add({key.data(), key.size()},
                                      {value.data(), value.size()}));
        }
        EXPECT_EQ(128, treeWriter->num_added);
    }

    void sortAndVerify() {
        ASSERT_EQ(COUCHSTORE_SUCCESS, treeWriter->sort());

        std::string previous;
        size_t count = 0;
        for (;; ++count) {
            auto record = MockTreeWriter::read_record(*treeWriter->stream);
            if (!record) {
                break;
            }
            EXPECT_GT(record->key, previous);
            EXPECT_EQ("value" + record->key, record->value);
            previous = std::move(record->key);
        }
        EXPECT_EQ(128, count);
    }

    static constexpr auto filePath = "tree_writer.tmp";

    static constexpr auto fileCopyPath = "tree_writer.tmp.copy";

    std::unique_ptr<MockTreeWriter> treeWriter;
    FileOpsInterface* fileOps = couchstore_get_default_file_ops();
    couchstore_error_info_t errinfo;
};

TEST_F(TreeWriterTest, Unencrypted) {
    EXPECT_FALSE(cb::io::isFile(filePath));
    open();
    populate();
    sortAndVerify();
    EXPECT_FALSE(cb::io::isFile(filePath));
}

TEST_F(TreeWriterTest, Encrypted) {
    ASSERT_EQ(COUCHSTORE_SUCCESS, treeWriter->enable_encryption());
    open();
    populate();
    sortAndVerify();
    EXPECT_FALSE(cb::io::isFile(filePath));
}

TEST_F(TreeWriterTest, DecryptNotEncrypted) {
    open();
    populate();
    ASSERT_EQ(COUCHSTORE_SUCCESS, treeWriter->sort());
    EXPECT_FALSE(cb::io::isFile(filePath));
    MockTreeWriter::rewind(*treeWriter->stream); // Flushes to file
    std::filesystem::copy("tree_writer.tmp1", fileCopyPath);
    treeWriter->close();
    EXPECT_FALSE(cb::io::isFile("tree_writer.tmp1"));
    ASSERT_EQ(COUCHSTORE_SUCCESS, treeWriter->enable_encryption());
    openCopy();
    MockTreeWriter::rewind(*treeWriter->stream);
    EXPECT_THROW(MockTreeWriter::read_record(*treeWriter->stream),
                 cb::crypto::MacVerificationError);
}

TEST_F(TreeWriterTest, ReadWithWrongKey) {
    ASSERT_EQ(COUCHSTORE_SUCCESS, treeWriter->enable_encryption());
    open();
    populate();
    ASSERT_EQ(COUCHSTORE_SUCCESS, treeWriter->sort());
    MockTreeWriter::rewind(*treeWriter->stream); // Flushes to file
    std::filesystem::copy("tree_writer.tmp1", fileCopyPath);
    treeWriter->close();
    treeWriter->cipher.reset();
    ASSERT_EQ(COUCHSTORE_SUCCESS, treeWriter->enable_encryption());
    openCopy();
    MockTreeWriter::rewind(*treeWriter->stream);
    EXPECT_THROW(MockTreeWriter::read_record(*treeWriter->stream),
                 cb::crypto::MacVerificationError);
}

TEST_F(TreeWriterTest, SortWithWrongKey) {
    ASSERT_EQ(COUCHSTORE_SUCCESS, treeWriter->enable_encryption());
    open();
    populate();
    MockTreeWriter::rewind(*treeWriter->stream); // Flushes to file
    std::filesystem::copy(filePath, fileCopyPath);
    treeWriter->close();
    EXPECT_FALSE(cb::io::isFile(filePath));
    treeWriter->cipher.reset();
    ASSERT_EQ(COUCHSTORE_SUCCESS, treeWriter->enable_encryption());
    openCopy();
    ASSERT_EQ(COUCHSTORE_ERROR_CORRUPT, treeWriter->sort());
}

TEST(MemorySafetyTest, ReadRootUndersizedBuffer) {
    char buf[12] = {};
    EXPECT_EQ(nullptr, read_root(buf, 4));
}

TEST(MemorySafetyTest, ReadKvExceedingBuffer) {
    // Encode a kv_length claiming klen=100, vlen=200 but provide only
    // sizeof(raw_kv_length) + a few extra bytes of actual data.
    constexpr size_t bufSize = 16;
    char buf[bufSize] = {};
    *reinterpret_cast<raw_kv_length*>(buf) = encode_kv_length(100, 200);

    sized_buf key;
    sized_buf value;
    // A safe implementation must return 0 when the claimed kv lengths
    // exceed the available buffer.
    EXPECT_EQ(0, read_kv(buf, 0, bufSize, key, value))
            << "read_kv should return 0 for a corrupted node that claims "
               "more data than the buffer contains";
}

TEST(MemorySafetyTest, FatbufGetOverflow) {
    // Allocate a small fatbuf
    auto fb = fatbuf_alloc(64);
    ASSERT_NE(nullptr, fb);

    // Consume some of the buffer to set pos > 0
    ASSERT_NE(nullptr, fatbuf_get(fb, 32));
    EXPECT_EQ(32, fb->pos);

    // Now try to get SIZE_MAX bytes. If the implementation checks
    // (pos + bytes > size) without overflow protection:
    // pos + SIZE_MAX wraps to (32 + SIZE_MAX) mod 2^64 = 31
    // 31 > 64 is false, so the check would pass!
    EXPECT_EQ(nullptr, fatbuf_get(fb, SIZE_MAX));

    fatbuf_free(fb);
}

TEST(MemorySafetyTest, BySeqReadDocinfoIdSizeOverflow) {
    // Build a minimal raw_seq_index_value buffer whose sizes field claims
    // an id of 200 bytes, but the buffer only has room for 2 bytes of id.
    constexpr size_t extraBytes = 2;
    constexpr size_t bufSize = sizeof(raw_seq_index_value) + extraBytes;
    char buf[bufSize] = {};

    auto raw = reinterpret_cast<raw_seq_index_value*>(buf);
    // Claim idsize=200 (fits in 12-bit field), datasize=0
    raw->sizes = encode_kv_length(200, 0);

    // Need a valid key for db_seq decoding (6 bytes)
    char keybuf[6] = {};
    sized_buf key{keybuf, sizeof(keybuf)};
    sized_buf val{buf, bufSize};

    DocInfo* info = nullptr;
    couchstore_error_t err = by_seq_read_docinfo(&info, &key, &val);

    // A safe implementation must detect idsize > extraSize and return corrupt.
    EXPECT_EQ(COUCHSTORE_ERROR_CORRUPT, err)
            << "by_seq_read_docinfo should reject idsize exceeding buffer";
    EXPECT_EQ(nullptr, info);
}

TEST(MemorySafetyTest, BySeqReadDocinfoUndersizedKey) {
    // Build a valid raw_seq_index_value with extra bytes for id
    constexpr size_t bufSize = sizeof(raw_seq_index_value) + 4;
    char buf[bufSize] = {};
    auto* raw = reinterpret_cast<raw_seq_index_value*>(buf);
    raw->sizes = encode_kv_length(4, 0);

    // Key is only 2 bytes - too short for a 6-byte sequence key
    char keybuf[2] = {0x01, 0x02};
    sized_buf key{keybuf, 2};
    sized_buf val{buf, bufSize};

    DocInfo* info = nullptr;
    couchstore_error_t err = by_seq_read_docinfo(&info, &key, &val);
    EXPECT_EQ(COUCHSTORE_ERROR_CORRUPT, err)
            << "by_seq_read_docinfo should reject key shorter than "
               "sizeof(raw_by_seq_key)";
    EXPECT_EQ(nullptr, info);
}

TEST(MemorySafetyTest, ReadPointerUndersizedBuffer) {
    arena* a = new_arena(256);
    ASSERT_NE(nullptr, a);

    // Provide a buffer smaller than sizeof(raw_node_pointer) (14 bytes)
    char buf[4] = {0x01, 0x02, 0x03, 0x04};
    sized_buf key{buf, 4};
    sized_buf val{buf, 4};

    // A safe implementation must return nullptr
    EXPECT_EQ(nullptr, read_pointer(a, key, val))
            << "read_pointer should reject buffer smaller than "
               "sizeof(raw_node_pointer)";

    delete_arena(a);
}

TEST(MemorySafetyTest, ByIdReduceUndersizedValue) {
    // Provide a nodelist item with data smaller than raw_id_index_value
    char buf[4] = {};
    nodelist item = {};
    item.data.buf = buf;
    item.data.size = 4;
    item.next = nullptr;

    char dst[64] = {};
    size_t size_r = 0;

    // A safe implementation must detect the undersized value and return
    // COUCHSTORE_ERROR_CORRUPT (or at least not read past the buffer).
    couchstore_error_t err = by_id_reduce(dst, &size_r, &item, 1, nullptr);
    EXPECT_EQ(COUCHSTORE_ERROR_CORRUPT, err)
            << "by_id_reduce should reject leaf value smaller than "
               "sizeof(raw_id_index_value)";
}

TEST(MemorySafetyTest, BySeqRereduceUndersizedReduceValue) {
    // Set up a node_pointer with a reduce_value that's too small
    char buf[2] = {};
    node_pointer ptr = {};
    ptr.reduce_value.buf = buf;
    ptr.reduce_value.size = 2;

    nodelist item = {};
    item.pointer = &ptr;
    item.next = nullptr;

    char dst[64] = {};
    size_t size_r = 0;

    couchstore_error_t err = by_seq_rereduce(dst, &size_r, &item, 1, nullptr);
    EXPECT_EQ(COUCHSTORE_ERROR_CORRUPT, err)
            << "by_seq_rereduce should reject reduce_value smaller than "
               "sizeof(raw_by_seq_reduce)";
}

TEST(MemorySafetyTest, ByIdRereduceUndersizedReduceValue) {
    // Set up a node_pointer with a reduce_value that's too small
    char buf[4] = {};
    node_pointer ptr = {};
    ptr.reduce_value.buf = buf;
    ptr.reduce_value.size = 4;

    nodelist item = {};
    item.pointer = &ptr;
    item.next = nullptr;

    char dst[64] = {};
    size_t size_r = 0;

    couchstore_error_t err = by_id_rereduce(dst, &size_r, &item, 1, nullptr);
    EXPECT_EQ(COUCHSTORE_ERROR_CORRUPT, err)
            << "by_id_rereduce should reject reduce_value smaller than "
               "sizeof(raw_by_id_reduce)";
}

TEST(MemorySafetyTest, ArenaSpecialCopyBufOobRead) {
    arena* a = new_arena(1024);
    ASSERT_NE(nullptr, a);

    // Create a buffer that's exactly sizeof(raw_seq_index_value) but encode
    // an idsize that claims there are 100 more bytes of id data.
    constexpr size_t bufSize = sizeof(raw_seq_index_value);
    char buf[bufSize] = {};
    auto* raw = reinterpret_cast<raw_seq_index_value*>(buf);
    // encode_kv_length encodes idsize=100, datasize=0 into the sizes field
    raw->sizes = encode_kv_length(100, 0);

    sized_buf val{buf, bufSize};

    DocInfo docinfo = {};
    docinfo.rev_meta.buf = nullptr;
    docinfo.rev_meta.size = 0;

    // Should return nullptr (reject) because sizeof(raw_seq_index_value) + 100
    // exceeds val.size
    sized_buf* result = arena_special_copy_buf_and_revmeta(a, &val, &docinfo);
    EXPECT_EQ(nullptr, result)
            << "arena_special_copy_buf_and_revmeta should reject val when "
               "sizeof(raw_seq_index_value) + idsize > val->size";

    delete_arena(a);
}

TEST(MemorySafetyTest, DbInfoUndersizedIdReduceValue) {
    // Set up a node_pointer with an undersized reduce_value
    char reduce_buf[4] = {0x01, 0x02, 0x03, 0x04};
    node_pointer id_root = {};
    id_root.reduce_value.buf = reduce_buf;
    id_root.reduce_value.size = 4; // Too small for raw_by_id_reduce (16 bytes)

    Db db = {};
    db.header.by_id_root = &id_root;
    db.header.by_seq_root = nullptr;
    db.header.local_docs_root = nullptr;

    DbInfo dbinfo = {};
    couchstore_error_t err = couchstore_db_info(&db, &dbinfo);
    EXPECT_EQ(COUCHSTORE_ERROR_CORRUPT, err)
            << "couchstore_db_info should reject by_id_root with "
               "reduce_value smaller than sizeof(raw_by_id_reduce)";

    // Prevent db_header destructor from freeing our stack-allocated pointer
    db.header.by_id_root = nullptr;
}

namespace {
/**
 * Bit-at-a-time reference implementation of the (reflected) CRC-32 used
 * for CRC32 mode. It is intentionally simple and independent of any lookup
 * tables or hardware acceleration.
 */
uint32_t referenceCrc32(const uint8_t* buf, size_t len) {
    uint32_t crc = 0xffffffff;
    for (size_t idx = 0; idx < len; ++idx) {
        crc ^= buf[idx];
        for (int bit = 0; bit < 8; ++bit) {
            crc = (crc >> 1) ^ (0xedb88320U & (0U - (crc & 1U)));
        }
    }
    return ~crc;
}

uint32_t crc32Checksum(std::string_view data) {
    return get_checksum(
            reinterpret_cast<const uint8_t*>(data.data()), data.size(), CRC32);
}

uint32_t clientHash(std::string_view key) {
    return client_hash_crc32(reinterpret_cast<const uint8_t*>(key.data()),
                             key.size());
}
} // namespace

/** Verify the well known CRC-32 check values (and that this isn't CRC-32C) */
TEST(Crc32Test, KnownValues) {
    EXPECT_EQ(0x00000000U, crc32Checksum(""));
    EXPECT_EQ(0xe8b7be43U, crc32Checksum("a"));
    // The standard CRC-32 check value (CRC-32C would be 0xe3069283)
    EXPECT_EQ(0xcbf43926U, crc32Checksum("123456789"));
    EXPECT_EQ(0x414fa339U,
              crc32Checksum("The quick brown fox jumps over the lazy dog"));
}

/**
 * client_hash_crc32 maps keys to vBuckets the same way as the clients so
 * the result must never change
 */
TEST(Crc32Test, ClientHash) {
    EXPECT_EQ(3187U, clientHash("foo"));
    EXPECT_EQ(20662U, clientHash("user::0000001"));
    EXPECT_EQ(449U, clientHash("pymc0"));
}

/**
 * Compare against the reference implementation for all lengths up to a few
 * KiB and with different alignments, to cover all of the code paths used by
 * the accelerated implementations (short tails, blocks, unaligned starts).
 * Also verify that perform_integrity_check() accepts a CRC-32 checksum for
 * both CRC32 and CRC_UNKNOWN (fallback after CRC-32C) mode.
 */
TEST(Crc32Test, MatchesReferenceImplementation) {
    std::mt19937 generator(0xc0ffee);
    std::uniform_int_distribution<int> distribution(0, 255);
    std::vector<uint8_t> data(4096 + 16);
    for (auto& byte : data) {
        byte = static_cast<uint8_t>(distribution(generator));
    }

    for (size_t offset = 0; offset < 16; ++offset) {
        for (size_t len = 0; len <= 4096; ++len) {
            const auto* ptr = data.data() + offset;
            const auto expected = referenceCrc32(ptr, len);
            ASSERT_EQ(expected, get_checksum(ptr, len, CRC32))
                    << "offset: " << offset << " len: " << len;
            ASSERT_EQ(1, perform_integrity_check(ptr, len, expected, CRC32))
                    << "offset: " << offset << " len: " << len;
            ASSERT_EQ(1,
                      perform_integrity_check(ptr, len, expected, CRC_UNKNOWN))
                    << "offset: " << offset << " len: " << len;
        }
    }
}

/**
 * In-memory FileOpsInterface which only implements the mandatory
 * methods (so that the default implementation of preadv/pwritev in
 * FileOpsInterface is used), and limits each read and write to
 * max_io bytes to exercise the handling of short reads and writes.
 */
class MemoryFileOps : public FileOpsInterface {
public:
    couch_file_handle constructor(couchstore_error_info_t*) override {
        return reinterpret_cast<couch_file_handle>(this);
    }
    couchstore_error_t open(couchstore_error_info_t*,
                            couch_file_handle*,
                            const char*,
                            int) override {
        return COUCHSTORE_SUCCESS;
    }
    couchstore_error_t close(couchstore_error_info_t*,
                             couch_file_handle) override {
        return COUCHSTORE_SUCCESS;
    }
    ssize_t pread(couchstore_error_info_t*,
                  couch_file_handle,
                  void* buf,
                  size_t nbytes,
                  cs_off_t offset) override {
        ++reads;
        if (size_t(offset) >= data.size()) {
            return 0;
        }
        const auto n = std::min({nbytes, max_io, data.size() - size_t(offset)});
        std::memcpy(buf, data.data() + offset, n);
        return ssize_t(n);
    }
    ssize_t pwrite(couchstore_error_info_t*,
                   couch_file_handle,
                   const void* buf,
                   size_t nbytes,
                   cs_off_t offset) override {
        ++writes;
        const auto n = std::min(nbytes, max_io);
        if (data.size() < size_t(offset) + n) {
            data.resize(offset + n);
        }
        std::memcpy(data.data() + offset, buf, n);
        return ssize_t(n);
    }
    cs_off_t goto_eof(couchstore_error_info_t*, couch_file_handle) override {
        return cs_off_t(data.size());
    }
    couchstore_error_t sync(couchstore_error_info_t*,
                            couch_file_handle) override {
        return COUCHSTORE_SUCCESS;
    }
    couchstore_error_t advise(couchstore_error_info_t*,
                              couch_file_handle,
                              cs_off_t,
                              cs_off_t,
                              couchstore_file_advice_t) override {
        return COUCHSTORE_SUCCESS;
    }
    void destructor(couch_file_handle) override {
    }

    std::string data;
    size_t max_io = 1000;
    size_t reads = 0;
    size_t writes = 0;
};

static std::string generateRandomData(size_t size) {
    std::minstd_rand rng{static_cast<uint32_t>(size)};
    std::string ret(size, '\0');
    for (auto& c : ret) {
        c = char(rng());
    }
    return ret;
}

/// Verify the default implementation of FileOpsInterface::pwritev and
/// FileOpsInterface::preadv (built on top of pwrite and pread)
TEST(FileOpsInterfaceTest, DefaultVectoredIo) {
    MemoryFileOps ops;
    ops.max_io = 100000;
    couchstore_error_info_t errinfo{};
    auto* handle = ops.constructor(&errinfo);
    const auto payload = generateRandomData(300000);
    const cs_off_t offset = 10;

    // Write the payload as a number of segments (including an empty one)
    // spanning multiple bounce buffers and requiring multiple pwrite calls
    std::vector<iovec> segments;
    const std::vector<size_t> sizes = {1, 0, 4095, 200000, 3, 95901};
    size_t pos = 0;
    for (auto size : sizes) {
        segments.push_back({const_cast<char*>(payload.data()) + pos, size});
        pos += size;
    }
    ASSERT_EQ(payload.size(), pos);
    ASSERT_EQ(ssize_t(payload.size()),
              ops.pwritev(&errinfo,
                          handle,
                          segments.data(),
                          int(segments.size()),
                          offset));
    ASSERT_EQ(offset + payload.size(), ops.data.size());
    EXPECT_EQ(payload, ops.data.substr(offset));
    // Copied through a 128k bounce buffer (131072 + 131072 + 37856 bytes),
    // and each pwrite is limited to 100000 bytes
    EXPECT_EQ(5, ops.writes);

    // Read it back with different segmentation, asking for more than is
    // available to verify that we get a short read at EOF
    std::string first(150000, '\0');
    std::string second(150005, '\0');
    std::vector<iovec> readSegments = {{first.data(), first.size()},
                                          {nullptr, 0},
                                          {second.data(), second.size()}};
    ASSERT_EQ(ssize_t(payload.size()),
              ops.preadv(&errinfo,
                         handle,
                         readSegments.data(),
                         int(readSegments.size()),
                         offset));
    EXPECT_EQ(payload, first + second.substr(0, 150000));
}

/**
 * FileOpsInterface forwarding to the default (OS) file ops, counting the
 * number of I/O calls performed (i.e. the number of system calls).
 */
class CountingFileOps : public FileOpsInterface {
public:
    couch_file_handle constructor(couchstore_error_info_t* errinfo) override {
        return ops.constructor(errinfo);
    }
    couchstore_error_t open(couchstore_error_info_t* errinfo,
                            couch_file_handle* handle,
                            const char* path,
                            int oflag) override {
        return ops.open(errinfo, handle, path, oflag);
    }
    couchstore_error_t close(couchstore_error_info_t* errinfo,
                             couch_file_handle handle) override {
        return ops.close(errinfo, handle);
    }
    ssize_t pread(couchstore_error_info_t* errinfo,
                  couch_file_handle handle,
                  void* buf,
                  size_t nbytes,
                  cs_off_t offset) override {
        ++reads;
        return ops.pread(errinfo, handle, buf, nbytes, offset);
    }
    ssize_t pwrite(couchstore_error_info_t* errinfo,
                   couch_file_handle handle,
                   const void* buf,
                   size_t nbytes,
                   cs_off_t offset) override {
        ++writes;
        return ops.pwrite(errinfo, handle, buf, nbytes, offset);
    }
    ssize_t preadv(couchstore_error_info_t* errinfo,
                   couch_file_handle handle,
                   const iovec* iov,
                   int iovcnt,
                   cs_off_t offset) override {
        ++reads;
        return ops.preadv(errinfo, handle, iov, iovcnt, offset);
    }
    ssize_t pwritev(couchstore_error_info_t* errinfo,
                    couch_file_handle handle,
                    const iovec* iov,
                    int iovcnt,
                    cs_off_t offset) override {
        ++writes;
        return ops.pwritev(errinfo, handle, iov, iovcnt, offset);
    }
    cs_off_t goto_eof(couchstore_error_info_t* errinfo,
                      couch_file_handle handle) override {
        return ops.goto_eof(errinfo, handle);
    }
    couchstore_error_t sync(couchstore_error_info_t* errinfo,
                            couch_file_handle handle) override {
        return ops.sync(errinfo, handle);
    }
    couchstore_error_t advise(couchstore_error_info_t* errinfo,
                              couch_file_handle handle,
                              cs_off_t offset,
                              cs_off_t len,
                              couchstore_file_advice_t advice) override {
        return ops.advise(errinfo, handle, offset, len, advice);
    }
    void destructor(couch_file_handle handle) override {
        ops.destructor(handle);
    }

    void reset() {
        reads = 0;
        writes = 0;
    }

    FileOpsInterface& ops = *couchstore_get_default_file_ops();
    size_t reads = 0;
    size_t writes = 0;
};

/**
 * Verify that documents of various sizes (around the block size, and
 * large enough to need more than IOV_MAX segments) survive a round trip
 * through the vectored write and read paths both with and without
 * buffered IO, and that the number of I/O calls doesn't grow with the
 * number of blocks the document spans.
 */
class VectoredIoTest
    : public CouchstoreBaseTest,
      public ::testing::WithParamInterface<std::tuple<bool, size_t>> {
protected:
    // Use a file name of our own, as other test programs (run in
    // parallel by ctest in the same directory) use testfile.couch
    VectoredIoTest() : CouchstoreBaseTest("testfile_vectored_io.couch") {
    }

    ~VectoredIoTest() override {
        // Close the db here instead of in the parent so that ops isn't
        // destructed when we try to close the db.
        clean_up();
    }

    bool isBuffered() const {
        return std::get<0>(GetParam());
    }
    size_t getDocSize() const {
        return std::get<1>(GetParam());
    }
    couchstore_error_t open_db(couchstore_open_flags flags) {
        if (!isBuffered()) {
            flags |= COUCHSTORE_OPEN_FLAG_UNBUFFERED;
        }
        return couchstore_open_db_ex(filePath.c_str(), flags, {}, &ops, &db);
    }

    CountingFileOps ops;
};

TEST_P(VectoredIoTest, DocumentRoundTrip) {
    // Store a small document followed by the large one so that the large
    // write follows data sitting in the write buffer (when buffered)
    Documents documents(2);
    documents.setDoc(0, "small", "small document");
    const auto value = generateRandomData(getDocSize());
    documents.setDoc(1, "large", value);

    ASSERT_EQ(COUCHSTORE_SUCCESS, open_db(COUCHSTORE_OPEN_FLAG_CREATE));
    ops.reset();
    ASSERT_EQ(COUCHSTORE_SUCCESS,
              couchstore_save_documents(
                      db, documents.getDocs(), documents.getDocInfos(), 2, 0));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(db));
    const auto writes = ops.writes;
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_close_file(db));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_free_db(db));
    db = nullptr;

    ASSERT_EQ(COUCHSTORE_SUCCESS, open_db(COUCHSTORE_OPEN_FLAG_RDONLY));
    ops.reset();
    Doc* doc = nullptr;
    ASSERT_EQ(COUCHSTORE_SUCCESS,
              couchstore_open_document(db, "large", 5, &doc, 0));
    ASSERT_NE(nullptr, doc);
    EXPECT_EQ(value, std::string_view(doc->data.buf, doc->data.size));
    couchstore_free_document(doc);
    const auto reads = ops.reads;

    // A 5MB document spans 1280 blocks; before the use of vectored I/O
    // that required (at least) one read and write per block.
    EXPECT_LE(writes, 16) << "Too many write calls";
    EXPECT_LE(reads, 16) << "Too many read calls";
}

INSTANTIATE_TEST_SUITE_P(
        Parameterised,
        VectoredIoTest,
        ::testing::Combine(::testing::Bool(),
                           ::testing::Values(0,
                                             1,
                                             COUCH_BLOCK_SIZE - 1,
                                             COUCH_BLOCK_SIZE,
                                             COUCH_BLOCK_SIZE + 1,
                                             100000,
                                             5 * 1024 * 1024)),
        [](const auto& info) {
            return fmt::format(
                    "{}_{}",
                    std::get<0>(info.param) ? "buffered" : "unbuffered",
                    std::get<1>(info.param));
        });

/**
 * The block prefixes inside a data chunk aren't covered by the chunk's
 * CRC; verify that a corrupt block prefix is detected when reading the
 * chunk.
 */
TEST_F(CouchstoreInternalTest, CorruptBlockPrefixInDocument) {
    ASSERT_EQ(COUCHSTORE_SUCCESS, open_db(COUCHSTORE_OPEN_FLAG_CREATE));
    Documents documents(1);
    documents.setDoc(0, "key", generateRandomData(3 * COUCH_BLOCK_SIZE));
    ASSERT_EQ(COUCHSTORE_SUCCESS,
              couchstore_save_document(
                      db, documents.getDoc(0), documents.getDocInfo(0), 0));
    ASSERT_EQ(COUCHSTORE_SUCCESS, couchstore_commit(db));

    DocInfo* info = nullptr;
    ASSERT_EQ(COUCHSTORE_SUCCESS,
              couchstore_docinfo_by_id(db, "key", 3, &info));
    Doc* doc = nullptr;
    ASSERT_EQ(COUCHSTORE_SUCCESS,
              couchstore_open_doc_with_docinfo(db, info, &doc, 0));
    couchstore_free_document(doc);
    doc = nullptr;

    // Overwrite the first block prefix within the document (a Data block
    // prefix) with Header
    const auto prefix_pos = cs_off_t(info->bp) -
                            (cs_off_t(info->bp) % COUCH_BLOCK_SIZE) +
                            COUCH_BLOCK_SIZE;
    const auto block_type = uint8_t(DiskBlockType::Header);
    couchstore_error_info_t errinfo;
    ASSERT_EQ(1,
              db->file.ops->pwrite(
                      &errinfo, db->file.handle, &block_type, 1, prefix_pos));

    EXPECT_EQ(COUCHSTORE_ERROR_CORRUPT,
              couchstore_open_doc_with_docinfo(db, info, &doc, 0));
    EXPECT_EQ(nullptr, doc);
    // The position reported is the start of the chunk's body (following
    // the 8 byte length and CRC)
    EXPECT_THAT(cb::couchstore::getLastInternalError(),
                StartsWith("'Couchstore::read_skipping_prefixes() Invalid "
                           "block prefix:1 expected:0 pos:" +
                           std::to_string(info->bp + 8) + " "));
    couchstore_free_docinfo(info);
}

/**
 * Verify that arena_alloc() returns memory aligned for any type, including
 * when the allocation has to be served from a new chunk (or from a chunk of
 * its own because it is bigger than the arena's chunk size). The arena is
 * used to allocate structs containing pointers and size_t members, which
 * must not be placed at misaligned addresses.
 */
TEST(ArenaTest, AllocIsAligned) {
    constexpr auto alignment = alignof(std::max_align_t);
    std::unique_ptr<arena, arena_deleter> a(new_arena(256));
    ASSERT_TRUE(a);

    for (size_t ii = 1; ii < 2000; ++ii) {
        // Misalign the arena's next block, then perform an aligned
        // allocation which eventually needs a new chunk
        auto* unaligned = arena_alloc_unaligned(a.get(), ii % 7);
        ASSERT_TRUE(unaligned || ii % 7 == 0);
        const auto size = (ii % 3 == 0) ? 1000 : (ii % 61) + 1;
        auto* block = arena_alloc(a.get(), size);
        ASSERT_NE(nullptr, block);
        EXPECT_EQ(0, reinterpret_cast<uintptr_t>(block) % alignment)
                << "ii:" << ii << " size:" << size;
        // Write to the whole block so that ASan can verify the block is
        // within the allocated memory
        std::memset(block, 0xff, size);
    }
}
