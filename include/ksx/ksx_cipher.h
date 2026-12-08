#pragma once

#include <stdint.h>
#include <stddef.h>

enum {
    KSX_NONCE_SIZE = 24,
    KSX_TAG_SIZE   = 16,
    KSX_KEY_SIZE   = 32
};

int ksx_encrypt(const uint8_t key[KSX_KEY_SIZE],
                const uint8_t nonce[KSX_NONCE_SIZE],
                const uint8_t *plaintext, size_t pt_len,
                uint8_t *ciphertext, uint8_t tag[KSX_TAG_SIZE]);

int ksx_decrypt(const uint8_t key[KSX_KEY_SIZE],
                const uint8_t nonce[KSX_NONCE_SIZE],
                const uint8_t *ciphertext, size_t ct_len,
                const uint8_t tag[KSX_TAG_SIZE],
                uint8_t *plaintext);
