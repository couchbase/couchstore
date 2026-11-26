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
#pragma once

#include <libcouchstore/couch_db.h>

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <span>

/// Total number of bytes described by the segments in iov
inline size_t iovec_total_size(std::span<const iovec> iov) {
    size_t total = 0;
    for (const auto& v : iov) {
        total += v.iov_len;
    }
    return total;
}

/**
 * Consume nbytes from the front of iov (used to continue after a partial
 * read or write). Fully consumed segments are dropped from the span and
 * a partially consumed segment is adjusted in place, so the segments
 * must be a mutable copy owned by the caller.
 */
inline void iovec_advance(std::span<iovec>& iov, size_t nbytes) {
    while (!iov.empty() && nbytes >= iov.front().iov_len) {
        nbytes -= iov.front().iov_len;
        iov = iov.subspan(1);
    }
    if (nbytes > 0 && !iov.empty()) {
        iov.front().iov_base =
                static_cast<char*>(iov.front().iov_base) + nbytes;
        iov.front().iov_len -= nbytes;
    }
}

/**
 * Copies data between a list of segments and a contiguous buffer, keeping
 * track of the current position within the segments across calls (used to
 * scatter / gather through a bounce buffer). The caller must not copy more
 * bytes than the segments have left.
 */
class IovecCursor {
public:
    explicit IovecCursor(std::span<const iovec> iov) : seg(iov.begin()) {
    }

    /// Copy the next nbytes of the segments into dst
    void gather(char* dst, size_t nbytes) {
        walk(nbytes, [dst](char* segment, size_t offset, size_t len) {
            std::memcpy(dst + offset, segment, len);
        });
    }

    /// Copy nbytes from src into the next part of the segments
    void scatter(const char* src, size_t nbytes) {
        walk(nbytes, [src](char* segment, size_t offset, size_t len) {
            std::memcpy(segment, src + offset, len);
        });
    }

private:
    /**
     * Walk the next nbytes of the segments, calling
     * fn(segment data, offset within the nbytes, length) for each
     * non-empty piece.
     */
    template <typename Fn>
    void walk(size_t nbytes, Fn fn) {
        size_t done = 0;
        while (done < nbytes) {
            const size_t n = std::min(nbytes - done, seg->iov_len - segOffset);
            if (n > 0) { // empty segments may have a null iov_base
                fn(static_cast<char*>(seg->iov_base) + segOffset, done, n);
            }
            done += n;
            segOffset += n;
            if (segOffset == seg->iov_len) {
                ++seg;
                segOffset = 0;
            }
        }
    }

    std::span<const iovec>::iterator seg;
    size_t segOffset = 0;
};
