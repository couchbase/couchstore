/* -*- Mode: C; tab-width: 4; c-basic-offset: 4; indent-tabs-mode: nil -*- */
#include "crc32.h"

#include <folly/hash/Checksum.h>
#include <platform/cbassert.h>
#include <platform/crc32c.h>

/*
 * Compute the standard CRC-32 (IEEE 802.3 polynomial 0x04C11DB7, reflected
 * 0xEDB88320, as used by zlib) checksum of the provided buffer. Note that
 * this is NOT CRC-32C (Castagnoli).
 *
 * folly::crc32_type() uses an initial value of ~0 and a final inversion,
 * which is exactly what the previous table driven implementation computed.
 * It selects a hardware accelerated implementation at runtime when
 * available (the ARMv8 CRC32 instructions, or PCLMULQDQ folding on x86-64)
 * and falls back to a portable software implementation otherwise.
 *
 * The output must never change as it is stored on disk (views and files
 * created before CRC-32C was introduced) and is used to map keys to
 * vBuckets.
 */
uint32_t hash_crc32(const uint8_t* key, size_t key_length) {
    return folly::crc32_type(key, key_length);
}

/*
 * Perform an integrity check of buf for buf_len bytes.
 *
 * A checksum of buf is created and compared against checksum argument.
 *
 * mode = UNKNOWN is an acceptable input. All modes are tried before failing.
 *
 * Returns 1 for success, 0 for failure.
 */
int perform_integrity_check(const uint8_t* buf,
                            size_t buf_len,
                            uint32_t checksum,
                            crc_mode_e mode) {
    bool success = false;
    if (mode == CRC_UNKNOWN || mode == CRC32C) {
        success = checksum == crc32c(buf, buf_len, 0);
        if (!success && mode == CRC_UNKNOWN) {
            success = checksum == hash_crc32(buf, buf_len);
        }
    } else {
        success = checksum == hash_crc32(buf, buf_len);
    }
    return int(success); // couchstore's C files need int instead of bool
}

/*
 * Get a checksum of buf for buf_len bytes.
 *
 * mode = UNKNOWN is an invalid input (triggers assert).
 */
uint32_t get_checksum(const uint8_t* buf,
                      size_t buf_len,
                      crc_mode_e mode) {
    if (mode == CRC32C) {
        return crc32c(buf, buf_len, 0);
    } else {
        cb_assert(mode == CRC32);
        return hash_crc32(buf, buf_len);
    }
}

uint32_t client_hash_crc32(const uint8_t* key, size_t key_length) {
    return (hash_crc32(key, key_length) >> 16) &
           0x7fff; // moxi/lcb etc... do this
}
