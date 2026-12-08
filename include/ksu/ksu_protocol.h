#pragma once

#include <stdint.h>
#include <stddef.h>

int ksu_pack_packet(uint8_t *out_buf, size_t max_len,
                    uint8_t packet_type, uint32_t session_id, uint64_t seq_num,
                    const uint8_t *payload, size_t payload_len,
                    const uint8_t *key, const uint8_t nonce[24],
                    const uint8_t *custom_tlv, size_t tlv_len);

int ksu_unpack_packet(const uint8_t *in_buf, size_t in_len,
                      uint8_t *out_type, uint32_t *out_session_id, uint64_t *out_seq_num,
                      uint8_t *out_payload, size_t *out_payload_len,
                      const uint8_t *key);