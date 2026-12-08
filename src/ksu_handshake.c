#include "ksu_handshake.h"
#include "ksu_protocol.h"
#include "monocypher.h"
#include <string.h>

static const uint8_t KSU_TYPE_HANDSHAKE = 0x01;

struct ksu_header {
    uint8_t  type;
    uint32_t session_id;
    uint64_t seq_num;
    uint8_t  nonce[24];
} __attribute__((packed));

int ksu_client_hello(uint8_t *out_buf, size_t max_len,
                     const uint8_t *client_x25519_priv, uint8_t *client_x25519_pub,
                     const uint8_t *client_identity_sec, const uint8_t nonce[24])
{
    if (max_len < 37 + 32 + 64) return -1; // warning
    
    crypto_x25519_public_key(client_x25519_pub, client_x25519_priv);

    struct ksu_header hdr;
    hdr.type = 0x01;
    hdr.session_id = 0;
    hdr.seq_num = 0;
    memcpy(hdr.nonce, nonce, 24);
    memcpy(out_buf, &hdr, 37);

    crypto_eddsa_sign(out_buf + 37 + 32, client_identity_sec, client_x25519_pub, 32);

    memcpy(out_buf + 37, client_x25519_pub, 32);

    return 37 + 32 + 64;
}

/*
void crypto_eddsa_sign(uint8_t        signature [64],
                       const uint8_t  secret_key[64],
                       const uint8_t *message, size_t message_size);

int crypto_eddsa_check(const uint8_t  signature [64],
                       const uint8_t  public_key[32],
                       const uint8_t *message, size_t message_size);

---------------------------------------------------------------------

void crypto_x25519_public_key(uint8_t       public_key[32],
                              const uint8_t secret_key[32]);

void crypto_x25519(uint8_t       raw_shared_secret[32],
                   const uint8_t your_secret_key  [32],
                   const uint8_t their_public_key [32]);

*/
int ksu_server_hello(const uint8_t *in_buf, size_t in_len,
                     uint8_t *out_buf, size_t max_len,
                     const uint8_t *server_x25519_priv, uint8_t *server_x25519_pub,
                     const uint8_t *server_identity_sec,
                     const uint8_t *expected_client_identity_pub,
                     const uint8_t nonce[24],
                     uint8_t *shared_secret)
{
    if (in_len < 37 + 32 + 64 || max_len < 37 + 32 + 64) return -1;

    const uint8_t *client_ephemeral_pub = in_buf + 37;
    const uint8_t *client_signature     = in_buf + 69;

    if (crypto_eddsa_check(client_signature, expected_client_identity_pub, client_ephemeral_pub, 32) != 0) {
        return -2;
    }

    crypto_x25519_public_key(server_x25519_pub, server_x25519_priv);
    crypto_x25519(shared_secret, server_x25519_priv, client_ephemeral_pub);

    struct ksu_header res;
    res.type = 0x01;
    res.session_id = 0;
    res.seq_num = 0;
    memcpy(res.nonce, nonce, 24);
    memcpy(out_buf, &res, 37);

    crypto_eddsa_sign(out_buf + 69, server_identity_sec, server_x25519_pub, 32);
    memcpy(out_buf + 37, server_x25519_pub, 32);

    return 37 + 32 + 64;
}

int ksu_client_finish(const uint8_t *in_buf, size_t in_len,
                      const uint8_t *client_x25519_priv,
                      const uint8_t *expected_server_identity_pub,
                      uint8_t *shared_secret)
{
    if (in_len < 37 + 32 + 64) return -1;

    struct ksu_header hdr;
    memcpy(&hdr, in_buf, 37);
    if (hdr.type != 0x01) return -1;

    const uint8_t *server_ephemeral_pub = in_buf + 37;
    const uint8_t *server_signature     = in_buf + 69;

    if (crypto_eddsa_check(server_signature, expected_server_identity_pub, server_ephemeral_pub, 32) != 0) {
        return -2;  
    }

    crypto_x25519(shared_secret, client_x25519_priv, server_ephemeral_pub);

    return 0;
}