#pragma once

#include <stdint.h>
#include <stddef.h>
#include "ksx_cipher.h"

/*
KSX_TYPE_11 - big
KSX_TYPE_00 - small / trash
KSX_TYPE_1 - medium
KSX_TYPE_0 - empty
*/
enum ksx_packet_type {
    KSX_TYPE_11 = 0x11,
    KSX_TYPE_00 = 0x00,
    KSX_TYPE_1  = 0x01,
    KSX_TYPE_0  = 0x02
};

struct ksx_header {
    uint8_t  apparent_type;   // 11, 00, 1, 0
    uint8_t  cross_link;
    uint8_t  block_id;
    uint8_t  seq_in_block;
    uint8_t  nonce[KSX_NONCE_SIZE];
    uint8_t  tag[KSX_TAG_SIZE];
} __attribute__((packed));

struct ksx_payload {
    uint8_t  real_type;
    uint16_t pad_len;
} __attribute__((packed));

enum {
    KSX_HEADER_SIZE = sizeof(struct ksx_header), 
    KSX_MAX_BLOCK   = 8
};

size_t ksx_pack(const uint8_t key[KSX_KEY_SIZE],
                uint64_t dtls_seq,
                uint8_t apparent_type,
                uint8_t real_type,
                uint8_t cross_link,
                uint8_t block_id,
                uint8_t seq_in_block,
                const uint8_t *data, size_t data_len,
                uint8_t *out, size_t out_max);

int ksx_unpack(const uint8_t key[KSX_KEY_SIZE],
               const uint8_t *packet, size_t pkt_len,
               uint8_t *out_real_type,
               uint8_t *out_cross_link,
               uint8_t *out_data, size_t out_max);
