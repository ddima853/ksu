#include "ksx_session.h"
#include <stdlib.h>
#include <string.h>

int ksx_session_init(struct ksx_session *sess, const uint8_t ksu_key[32]) {
    if (!sess || !ksu_key)
        return -1;

    memcpy(sess->session_key, ksu_key, KSX_SESSION_KEY_SIZE);
    sess->dtls_seq = 1;
    sess->block_id = 1;
    sess->seq_in_block = 0;

    ksx_super_init(&sess->super, sess->block_id);

    return 0;
}

size_t ksx_session_pack(struct ksx_session *sess, uint8_t real_type,
                        const uint8_t *data, size_t data_len, uint8_t *out,
                        size_t out_max) {
    if (!sess || !out)
        return 0;

    // Решаем apparent_type через суперпозицию
    uint8_t apparent = ksx_super_decide(&sess->super, real_type);
    uint8_t cross = ksx_super_crosslink(&sess->super, sess->seq_in_block);

    // Упаковываем через KSX
    size_t len = ksx_pack(sess->session_key, sess->dtls_seq, apparent,
                          real_type, cross, sess->block_id, sess->seq_in_block,
                          data, data_len, out, out_max);

    // Инкрементируем счётчики
    sess->dtls_seq++;
    sess->seq_in_block++;
    if (sess->seq_in_block >= KSX_MAX_BLOCK) {
        sess->seq_in_block = 0;
        sess->block_id++;
        ksx_super_init(&sess->super, sess->block_id);
    }

    return len;
}

int ksx_session_unpack(struct ksx_session *sess, const uint8_t *packet,
                       size_t pkt_len, uint8_t *out_real_type,
                       uint8_t *out_data, size_t out_max) {
    if (!sess || !packet || !out_real_type || !out_data)
        return -1;

    uint64_t pkt_seq = 0;
    for (int i = 0; i < 6; i++) {
        pkt_seq = (pkt_seq << 8) | packet[5 + i];
    }
    sess->dtls_seq = pkt_seq + 1;

    uint8_t cross_link;
    int dl = ksx_unpack(sess->session_key, packet, pkt_len, out_real_type,
                        &cross_link, out_data, out_max);

    if (dl >= 0) {
        sess->seq_in_block++;
        if (sess->seq_in_block >= KSX_MAX_BLOCK) {
            sess->seq_in_block = 0;
            sess->block_id++;
            ksx_super_init(&sess->super, sess->block_id);
        }
    }

    return dl;
}

void ksx_session_reset(struct ksx_session *sess) {
    if (!sess)
        return;
    sess->dtls_seq = 1;
    sess->block_id = 1;
    sess->seq_in_block = 0;
    ksx_super_init(&sess->super, sess->block_id);
}