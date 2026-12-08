#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "monocypher.h"

static void fill_random(uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) buf[i] = rand() & 0xFF;
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <client_id_file> <server_id_file>\n", argv[0]);
        return 1;
    }

    // Генерируем ключи клиента
    uint8_t client_seed[32];
    uint8_t client_sec[64];
    uint8_t client_pub[32];
    fill_random(client_seed, 32);
    crypto_eddsa_key_pair(client_sec, client_pub, client_seed);

    // Генерируем ключи сервера
    uint8_t server_seed[32];
    uint8_t server_sec[64];
    uint8_t server_pub[32];
    fill_random(server_seed, 32);
    crypto_eddsa_key_pair(server_sec, server_pub, server_seed);

    // Сохраняем клиентские ключи (секрет + публичный)
    FILE *f = fopen(argv[1], "wb");
    fwrite(client_sec, 64, 1, f);
    fwrite(client_pub, 32, 1, f);
    fclose(f);

    // Сохраняем серверные ключи
    f = fopen(argv[2], "wb");
    fwrite(server_sec, 64, 1, f);
    fwrite(server_pub, 32, 1, f);
    fclose(f);

    printf("Ключи сгенерированы:\n");
    printf("  Клиент: %s (96 байт)\n", argv[1]);
    printf("  Сервер: %s (96 байт)\n", argv[2]);
    printf("Публичный ключ клиента: ");
    for (int i = 0; i < 4; i++) printf("%02x", client_pub[i]);
    printf("...\n");
    printf("Публичный ключ сервера: ");
    for (int i = 0; i < 4; i++) printf("%02x", server_pub[i]);
    printf("...\n");

    return 0;
}