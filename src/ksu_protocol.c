#include "ksu_protocol.h"
#include "monocypher.h"
#include <string.h>

// Структура спрятана здесь, как и должно быть
struct ksu_header {
    uint8_t type;
    uint32_t session_id;
    uint64_t seq_num;
    uint8_t nonce[24]; // <-- Nonce теперь часть внутреннего представления заголовка
} __attribute__((packed));

struct ksu_tlv {
    uint8_t type;
    uint16_t length;
} __attribute__((packed));

int ksu_pack_packet(uint8_t *out_buf, size_t max_len,
                    uint8_t packet_type, uint32_t session_id, uint64_t seq_num,
                    const uint8_t *payload, size_t payload_len,
                    const uint8_t *key, const uint8_t nonce[24],
                    const uint8_t *custom_tlv, size_t tlv_len) {
    
    size_t header_size = sizeof(struct ksu_header);
    if (header_size + tlv_len + payload_len + 16 > max_len) {
        return -1;
    }

    size_t offset = 0;

    // 1. Формируем заголовок
    struct ksu_header hdr;
    hdr.type = packet_type;
    hdr.session_id = session_id;
    hdr.seq_num = seq_num;
    memcpy(hdr.nonce, nonce, 24); // Копируем nonce в заголовок

    memcpy(out_buf + offset, &hdr, header_size);
    offset += header_size;

    // 2. Добавляем TLV (если есть)
    if (custom_tlv != NULL && tlv_len > 0) {
        memcpy(out_buf + offset, custom_tlv, tlv_len);
        offset += tlv_len;
    }

    // 3. Шифрование. AAD включает заголовок (с nonce), защищая его от подмены.
    uint8_t mac[16];
    crypto_aead_lock(
        out_buf + offset, // ciphertext
        mac,              // mac
        key, 
        nonce,            // nonce
        out_buf, offset,  // AAD (заголовок + TLV)
        payload, payload_len
    );
    offset += payload_len;

    // 4. Дописываем MAC
    memcpy(out_buf + offset, mac, 16);
    offset += 16;

    return (int)offset;
}

int ksu_unpack_packet(const uint8_t *in_buf, size_t in_len,
                      uint8_t *out_type, uint32_t *out_session_id, uint64_t *out_seq_num,
                      uint8_t *out_payload, size_t *out_payload_len,
                      const uint8_t *key) 
{
    size_t header_size = sizeof(struct ksu_header);
    if (in_len < header_size + 16) {
        return -1;
    }

    // 1. Читаем заголовок (включая nonce) напрямую из буфера
    struct ksu_header hdr;
    memcpy(&hdr, in_buf, header_size);

    // 2. Определяем границы данных
    size_t offset = header_size; 
    const uint8_t *mac = in_buf + in_len - 16;
    const uint8_t *ciphertext = in_buf + offset;
    size_t ciphertext_len = in_len - offset - 16;

    // 3. Расшифровываем, используя nonce, который мы ТОЛЬКО ЧТО извлекли из заголовка
    int res = crypto_aead_unlock(
        out_payload,
        mac,
        key,
        hdr.nonce,        // <-- Берем nonce из распарсенного заголовка!
        in_buf, offset,   // AAD (проверяем целостность заголовка)
        ciphertext, ciphertext_len
    );

    if (res != 0) {
        return -1;
    }

    *out_type = hdr.type;
    *out_session_id = hdr.session_id;
    *out_seq_num = hdr.seq_num;
    *out_payload_len = ciphertext_len; 

    return 0;
}