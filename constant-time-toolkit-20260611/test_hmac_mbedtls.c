/*
 * mbedTLS HMAC-SHA256 constant-time test (hash / 哈希)
 */

#define DUDECT_IMPLEMENTATION
#include "dudect/src/dudect.h"

#include <mbedtls/md.h>
#include <string.h>
#include <stdio.h>

#define HMAC_KEY_SIZE 32
#define MESSAGE_SIZE  64
#define CHUNK_SIZE    (HMAC_KEY_SIZE + MESSAGE_SIZE)

uint8_t do_one_computation(uint8_t *data) {
    uint8_t digest[32];
    const mbedtls_md_info_t *md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    mbedtls_md_hmac(md_info,
                    data, HMAC_KEY_SIZE,
                    data + HMAC_KEY_SIZE, MESSAGE_SIZE,
                    digest);
    return digest[0];
}

void prepare_inputs(dudect_config_t *c, uint8_t *input_data, uint8_t *classes) {
    randombytes(input_data, c->number_measurements * c->chunk_size);

    for (size_t i = 0; i < c->number_measurements; i++) {
        classes[i] = randombit();
        uint8_t *chunk = input_data + i * c->chunk_size;
        if (classes[i] == 0) {
            memset(chunk, 0x00, HMAC_KEY_SIZE);
        }
    }
}

#include "include/dudect_runner.h"

int main(void) {
    static const dudect_test_meta_t meta = {
        .test_id = "mbedtls_hmac_sha256",
        .library = "mbedtls",
        .category = "hash",
        .algorithm = "HMAC-SHA256",
        .target_api = "mbedtls_md_hmac(MBEDTLS_MD_SHA256, key, message)",
        .secret_field = "hmac_key",
        .class0_desc = "fixed zero HMAC key",
        .class1_desc = "random HMAC key",
        .leak_hypothesis = "key-dependent timing in SHA256 compression",
        .chunk_size = CHUNK_SIZE,
        .number_measurements = 1000,
        .max_rounds = 0,
    };
    return run_dudect_test(&meta);
}
