#pragma once
#include <stdint.h>
#include <stddef.h>

int ksu_client_hello(uint8_t *out_buf, size_t max_len,
                     const uint8_t *client_x25519_priv, uint8_t *client_x25519_pub,
                     const uint8_t *client_identity_sec,
                     const uint8_t nonce[24]);
                     
int ksu_server_hello(const uint8_t *in_buf, size_t in_len,
                     uint8_t *out_buf, size_t max_len,
                     const uint8_t *server_x25519_priv, uint8_t *server_x25519_pub,
                     const uint8_t *server_identity_sec,
                     const uint8_t *expected_client_identity_pub,
                     const uint8_t nonce[24],
                     uint8_t *shared_secret);

int ksu_client_finish(const uint8_t *in_buf, size_t in_len,
                      const uint8_t *client_x25519_priv,
                      const uint8_t *expected_server_identity_pub,
                      uint8_t *shared_secret);