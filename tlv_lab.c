#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stddef.h>

#define BUFFER_SIZE 256

struct tlv_header {
    uint8_t type;
    uint8_t length;
} __attribute__((packed));

void parse_tlv(const uint8_t *buf, size_t buf_len) {
    size_t offset = 0;

    while (offset + sizeof(struct tlv_header) <= buf_len) {
        const struct tlv_header *hdr = (const struct tlv_header*)(buf + offset);

        printf("Тип: 0x%02X, Длина: %u\n", hdr->type, hdr->length);

        if (offset + sizeof(struct tlv_header) + hdr->length > buf_len) {
            printf("  [!] Ошибка: TLV выходит за границы буфера\n");
            break;
        }

        const uint8_t *val = buf + offset + sizeof(struct tlv_header);

        for (int i = 0; i < hdr->length; i++) {
            printf("Hex: %02X\n", val[i]);
        }

        offset += sizeof(struct tlv_header) + hdr->length;
    }
}

size_t create_tlv(uint8_t *out_buf, size_t max_len, uint8_t type, const uint8_t *value, uint8_t length) {
    if ((sizeof(struct tlv_header) + length) > max_len) {
        return 0;
    }

    struct tlv_header *hdr = (struct tlv_header *)out_buf;
    hdr->type = type;
    hdr->length = length;

    memcpy(out_buf + sizeof(struct tlv_header), value, length);

    return sizeof(struct tlv_header) + length;
}

int main() {
    uint8_t my_buffer[256];
    // smemset
    size_t offset = 0;

    offset += create_tlv(my_buffer + offset, sizeof(my_buffer) - offset, 0x01, (const uint8_t*)"Paula", 5);

    uint8_t num = 0x1E;
    offset += create_tlv(my_buffer + offset, sizeof(my_buffer) - offset, 0x02, &num, 1);

    printf("Создано %zu байт TLV-данных:\n", offset);
    
    parse_tlv(my_buffer, offset);

    return 0;
}