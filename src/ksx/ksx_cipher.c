#include "ksx_cipher.h"
#include "Monocypher/src/monocypher.h"
#include "Monocypher/src/optional/monocypher-ed25519.h"

int ksx_encrypt(const uint8_t key[KSX_KEY_SIZE],
                const uint8_t nonce[KSX_NONCE_SIZE],
                const uint8_t *plaintext, size_t pt_len,
                uint8_t *ciphertext, uint8_t tag[KSX_TAG_SIZE]) {
    crypto_aead_lock(ciphertext, tag, key, nonce,
                     NULL, 0, plaintext, pt_len);
    return 0;
}

int ksx_decrypt(const uint8_t key[KSX_KEY_SIZE],
                const uint8_t nonce[KSX_NONCE_SIZE],
                const uint8_t *ciphertext, size_t ct_len,
                const uint8_t tag[KSX_TAG_SIZE],
                uint8_t *plaintext) {
    uint8_t mac[KSX_TAG_SIZE];
    for (int i = 0; i < KSX_TAG_SIZE; i++) {
        mac[i] = tag[i];
    }

    int rc = crypto_aead_unlock(plaintext, mac, key, nonce,
                                NULL, 0, ciphertext, ct_len);
    return rc;
}
