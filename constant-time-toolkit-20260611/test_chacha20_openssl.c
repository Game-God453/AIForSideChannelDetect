/*
 * OpenSSL ChaCha20 constant-time test (lightweight symmetric / 轻量对称)
 *
 * ChaCha20 is a lightweight stream cipher widely used in TLS and IoT stacks.
 * Class 0: fixed zero key
 * Class 1: random key
 * Nonce and plaintext are random in both classes.
 */

#define DUDECT_IMPLEMENTATION
#include "dudect/src/dudect.h"

#include <openssl/evp.h>
#include <string.h>
#include <stdio.h>

#define KEY_SIZE      32
#define NONCE_SIZE    12
#define PLAINTEXT_SIZE 64
#define CHUNK_SIZE    (KEY_SIZE + NONCE_SIZE + PLAINTEXT_SIZE)

uint8_t do_one_computation(uint8_t *data) {
    uint8_t ciphertext[PLAINTEXT_SIZE];
    int out_len = 0;
    int total = 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();

    if (ctx == NULL) {
        return 0;
    }

    EVP_EncryptInit_ex(ctx, EVP_chacha20(), NULL, data, data + KEY_SIZE);
    EVP_EncryptUpdate(ctx, ciphertext, &out_len,
                      data + KEY_SIZE + NONCE_SIZE, PLAINTEXT_SIZE);
    total += out_len;
    EVP_EncryptFinal_ex(ctx, ciphertext + total, &out_len);
    EVP_CIPHER_CTX_free(ctx);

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
        .test_id = "openssl_chacha20",
        .library = "openssl",
        .category = "lightweight",
        .algorithm = "ChaCha20",
        .target_api = "EVP_EncryptInit_ex(EVP_chacha20())",
        .secret_field = "key",
        .class0_desc = "fixed zero key",
        .class1_desc = "random key",
        .leak_hypothesis = "key-dependent branches in ChaCha20 quarter-round",
        .chunk_size = CHUNK_SIZE,
        .number_measurements = 1000,
        .max_rounds = 0,
    };
    return run_dudect_test(&meta);
}
