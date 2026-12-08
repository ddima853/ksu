#ifndef KSX_SESSION_H
#define KSX_SESSION_H

#include <stdint.h>
#include <stddef.h>
#include "ksx_cipher.h"
#include "ksx_packet.h"
#include "ksx_superposition.h"

#define KSX_SESSION_KEY_SIZE 32
#define KSX_MAX_PAYLOAD 4096

struct ksx_session {
    uint8_t session_key[KSX_SESSION_KEY_SIZE];  // из KSU handshake
    uint64_t dtls_seq;                           // sequence counter
    struct ksx_super super;                      // состояние суперпозиции
    uint8_t block_id;                            // текущий блок
    uint8_t seq_in_block;                        // позиция в блоке
};

// Инициализация сессии после KSU-handshake
int ksx_session_init(struct ksx_session *sess, const uint8_t ksu_key[32]);

// Упаковка данных (автоматически решает apparent_type, cross_link)
size_t ksx_session_pack(struct ksx_session *sess,
                        uint8_t real_type,
                        const uint8_t *data, size_t data_len,
                        uint8_t *out, size_t out_max);

// Распаковка данных
int ksx_session_unpack(struct ksx_session *sess,
                       const uint8_t *packet, size_t pkt_len,
                       uint8_t *out_real_type,
                       uint8_t *out_data, size_t out_max);

// Сброс сессии (для нового блока)
void ksx_session_reset(struct ksx_session *sess);

#endif