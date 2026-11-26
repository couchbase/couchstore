/*
 *     Copyright 2026 Couchbase, Inc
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

// Default (fallback) implementations of the vectored I/O methods in
// FileOpsInterface. They are expressed in terms of pread()/pwrite() so
// that every existing implementation (including wrappers which don't know
// about the vectored methods) keeps working, while still issuing far
// fewer calls than one per segment.

#include "couchstore_config.h"

#include "iovec_util.h"

#include <libcouchstore/couch_db.h>

#include <algorithm>
#include <vector>

/// Upper bound for the temporary buffer used by the fallback methods
static constexpr size_t BounceBufferSize = 128 * 1024;

ssize_t FileOpsInterface::preadv(couchstore_error_info_t* errinfo,
                                 couch_file_handle handle,
                                 const iovec* iov,
                                 int iovcnt,
                                 cs_off_t offset) {
    if (iovcnt == 1) {
        return pread(errinfo, handle, iov[0].iov_base, iov[0].iov_len, offset);
    }
    std::span<const iovec> segments(iov, iovcnt);
    const size_t total = iovec_total_size(segments);
    if (total == 0) {
        return 0;
    }
    const size_t bounceSize = std::min(total, BounceBufferSize);
    std::vector<char> bounce(bounceSize);

    IovecCursor cursor(segments);
    size_t done = 0;
    while (done < total) {
        // Fill the bounce buffer from the file
        const size_t want = std::min(total - done, bounceSize);
        size_t got = 0;
        while (got < want) {
            const auto nr = pread(errinfo,
                                  handle,
                                  bounce.data() + got,
                                  want - got,
                                  offset + done + got);
            if (nr < 0) {
                return nr;
            }
            if (nr == 0) {
                break; // EOF
            }
            got += nr;
        }

        // Scatter it into the segments
        cursor.scatter(bounce.data(), got);
        done += got;
        if (got < want) {
            break; // EOF
        }
    }
    return static_cast<ssize_t>(done);
}

ssize_t FileOpsInterface::pwritev(couchstore_error_info_t* errinfo,
                                  couch_file_handle handle,
                                  const iovec* iov,
                                  int iovcnt,
                                  cs_off_t offset) {
    if (iovcnt == 1) {
        return pwrite(errinfo, handle, iov[0].iov_base, iov[0].iov_len, offset);
    }
    std::span<const iovec> segments(iov, iovcnt);
    const size_t total = iovec_total_size(segments);
    if (total == 0) {
        return 0;
    }
    const size_t bounceSize = std::min(total, BounceBufferSize);
    std::vector<char> bounce(bounceSize);

    IovecCursor cursor(segments);
    size_t done = 0;
    while (done < total) {
        // Gather the next chunk into the bounce buffer
        const size_t want = std::min(total - done, bounceSize);
        cursor.gather(bounce.data(), want);

        // And write it out
        size_t written = 0;
        while (written < want) {
            const auto nw = pwrite(errinfo,
                                   handle,
                                   bounce.data() + written,
                                   want - written,
                                   offset + done + written);
            if (nw < 0) {
                return nw;
            }
            if (nw == 0) {
                // Let the caller decide how to handle the short write
                return static_cast<ssize_t>(done + written);
            }
            written += nw;
        }
        done += want;
    }
    return static_cast<ssize_t>(done);
}
