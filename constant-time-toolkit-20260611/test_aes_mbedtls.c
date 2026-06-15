/*
 * mbedTLS AES-128-ECB constant-time test (block cipher / 分组密码)
 */

#define DUDECT_IMPLEMENTATION
#include "dudect/src/dudect.h"

#include <mbedtls/aes.h>
#include <string.h>
#include <stdio.h>

#define AES_KEY_SIZE   16
#define AES_BLOCK_SIZE 16
#define CHUNK_SIZE     (AES_KEY_SIZE + AES_BLOCK_SIZE)

uint8_t do_one_computation(uint8_t *data) {
    mbedtls_aes_context aes_ctx;
    uint8_t ciphertext[AES_BLOCK_SIZE];

    mbedtls_aes_init(&aes_ctx);
    mbedtls_aes_setkey_enc(&aes_ctx, data, 128);
    mbedtls_aes_crypt_ecb(&aes_ctx, MBEDTLS_AES_ENCRYPT,
                          data + AES_KEY_SIZE, ciphertext);
    mbedtls_aes_free(&aes_ctx);
    return ciphertext[0];
}

void prepare_inputs(dudect_config_t *c, uint8_t *input_data, uint8_t *classes) {
    randombytes(input_data, c->number_measurements * c->chunk_size);

    for (size_t i = 0; i < c->number_measurements; i++) {
        classes[i] = randombit();
        uint8_t *chunk = input_data + i * c->chunk_size;
        if (classes[i] == 0) {
            memset(chunk, 0x00, AES_KEY_SIZE);
        }
    }
}

#include "include/dudect_runner.h"

int main(void) {
    static const dudect_test_meta_t meta = {
        .test_id = "mbedtls_aes128_ecb",
        .library = "mbedtls",
        .category = "block",
        .algorithm = "AES-128-ECB",
        .target_api = "mbedtls_aes_setkey_enc + mbedtls_aes_crypt_ecb",
        .secret_field = "key",
        .class0_desc = "fixed zero key",
        .class1_desc = "random key",
        .leak_hypothesis = "key-dependent cache access in software AES",
        .chunk_size = CHUNK_SIZE,
        .number_measurements = 1000,
        .max_rounds = 0,
    };
    return run_dudect_test(&meta);
}
