/*
 * mbedTLS ChaCha20 constant-time test (lightweight symmetric / 轻量对称)
 */

#define DUDECT_IMPLEMENTATION
#include "dudect/src/dudect.h"

#include <mbedtls/chacha20.h>
#include <string.h>
#include <stdio.h>

#define KEY_SIZE       32
#define NONCE_SIZE     12
#define PLAINTEXT_SIZE 64
#define CHUNK_SIZE     (KEY_SIZE + NONCE_SIZE + PLAINTEXT_SIZE)

uint8_t do_one_computation(uint8_t *data) {
    uint8_t ciphertext[PLAINTEXT_SIZE];

    mbedtls_chacha20_crypt(data,
                           data + KEY_SIZE,
                           0U,
                           PLAINTEXT_SIZE,
                           data + KEY_SIZE + NONCE_SIZE,
                           ciphertext);
    return ciphertext[0];
}

void prepare_inputs(dudect_config_t *c, uint8_t *input_data, uint8_t *classes) {
    randombytes(input_data, c->number_measurements * c->chunk_size);

    for (size_t i = 0; i < c->number_measurements; i++) {
        classes[i] = randombit();
        uint8_t *chunk = input_data + i * c->chunk_size;
        if (classes[i] == 0) {
            memset(chunk, 0x00, KEY_SIZE);
        }
    }
}

#include "include/dudect_runner.h"

int main(void) {
    static const dudect_test_meta_t meta = {
        .test_id = "mbedtls_chacha20",
        .library = "mbedtls",
        .category = "lightweight",
        .algorithm = "ChaCha20",
        .target_api = "mbedtls_chacha20_crypt",
        .secret_field = "key",
        .class0_desc = "fixed zero key",
        .class1_desc = "random key",
        .leak_hypothesis = "key-dependent branches in ChaCha20 core",
        .chunk_size = CHUNK_SIZE,
        .number_measurements = 1000,
        .max_rounds = 0,
    };
    return run_dudect_test(&meta);
}
