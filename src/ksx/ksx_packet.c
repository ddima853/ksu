#include "ksx_packet.h"
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

enum { DTLS_RECORD_HEADER_SIZE = 13 };

size_t ksx_pack(const uint8_t key[KSX_KEY_SIZE], uint64_t dtls_seq,
                uint8_t apparent_type, uint8_t real_type, uint8_t cross_link,
                uint8_t block_id, uint8_t seq_in_block, const uint8_t *data,
                size_t data_len, uint8_t *out, size_t out_max) {

    uint16_t pad;
    getrandom(&pad, sizeof(pad), 0);
    pad = pad % 65;

    // plaintext: [real_type 1][pad_len 2][pad pad_len][data]
    size_t pt_len = 1 + 2 + pad + data_len;
    size_t ksx_total_len = KSX_HEADER_SIZE + pt_len;
    size_t total_out_len = DTLS_RECORD_HEADER_SIZE + ksx_total_len;

    if (total_out_len > out_max || ksx_total_len > 0xFFFF) {
        return 0;
    }

    uint8_t *plaintext = malloc(pt_len);
    if (!plaintext)
        return 0;

    plaintext[0] = real_type;
    plaintext[1] = pad & 0xFF;
    plaintext[2] = (pad >> 8) & 0xFF;
    getrandom(plaintext + 3, pad, 0); // случайный мусор
    memcpy(plaintext + 3 + pad, data, data_len);

    out[0] = 0x17; // Content Type: Application Data (23)
    out[1] = 0xfe; // Version: DTLS 1.2 (0xfefd)
    out[2] = 0xfd;
    out[3] = 0x00; // Epoch: 1 (после ClientHello)
    out[4] = 0x01;
    out[5] = (dtls_seq >> 40) & 0xFF;
    out[6] = (dtls_seq >> 32) & 0xFF;
    out[7] = (dtls_seq >> 24) & 0xFF;
    out[8] = (dtls_seq >> 16) & 0xFF;
    out[9] = (dtls_seq >> 8) & 0xFF;
    out[10] = dtls_seq & 0xFF;
    out[11] = (ksx_total_len >> 8) & 0xFF;
    out[12] = ksx_total_len & 0xFF;

    struct ksx_header *hdr =
        (struct ksx_header *)(out + DTLS_RECORD_HEADER_SIZE);
    hdr->apparent_type = apparent_type;
    hdr->cross_link = cross_link;
    hdr->block_id = block_id;
    hdr->seq_in_block = seq_in_block;
    getrandom(hdr->nonce, KSX_NONCE_SIZE, 0);

    uint8_t *ct = out + DTLS_RECORD_HEADER_SIZE + KSX_HEADER_SIZE;
    ksx_encrypt(key, hdr->nonce, plaintext, pt_len, ct, hdr->tag);

    free(plaintext);
    return total_out_len;
}

int ksx_unpack(const uint8_t key[KSX_KEY_SIZE], const uint8_t *packet,
               size_t pkt_len, uint8_t *out_real_type, uint8_t *out_cross_link,
               uint8_t *out_data, size_t out_max) {

    if (pkt_len < DTLS_RECORD_HEADER_SIZE + KSX_HEADER_SIZE)
        return -1;

    /* DTLS length = реальный размер KSX-пакета (header + ct + tag).
       Без него onion-pad в хвосте ломает AEAD. */
    uint16_t dtls_len = (uint16_t)((packet[11] << 8) | packet[12]);

    /* Проверка, что dtls_len не вылезает за фактический буфер */
    if ((size_t)dtls_len + DTLS_RECORD_HEADER_SIZE > pkt_len)
        return -1;

    const struct ksx_header *hdr =
        (const struct ksx_header *)(packet + DTLS_RECORD_HEADER_SIZE);
    const uint8_t *ct = packet + DTLS_RECORD_HEADER_SIZE + KSX_HEADER_SIZE;

    /* ct_len = длина ciphertext+tag, вычисленная из DTLS length */
    size_t ct_len = (size_t)dtls_len - KSX_HEADER_SIZE;

    if (ct_len < 3 || ct_len > 65536)
        return -1;

    uint8_t plaintext[65536];
    if (ksx_decrypt(key, hdr->nonce, ct, ct_len, hdr->tag, plaintext) < 0) {
        return -1;
    }

    *out_real_type = plaintext[0];
    *out_cross_link = hdr->cross_link;

    uint16_t pad = plaintext[1] | (plaintext[2] << 8);
    if (3 + (size_t)pad > ct_len)
        return -1;

    size_t data_len = ct_len - 3 - pad;
    if (data_len > out_max)
        data_len = out_max;
    memcpy(out_data, plaintext + 3 + pad, data_len);

    return (int)data_len;
}