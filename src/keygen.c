#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "monocypher.h"

void print_key(const char *name, const uint8_t *key, size_t len) {
    printf("static const uint8_t %s[%zu] = {\n    ", name, len);
    for (size_t i = 0; i < len; i++) {
        printf("0x%02x%s", key[i], (i == len - 1) ? "" : ((i % 16 == 15) ? ",\n    " : ", "));
    }
    printf("\n};\n\n");
}

int main() {
    uint8_t seed[32];
    uint8_t secret_key[64];
    uint8_t public_key[32];

    // 1. Генерируем пару для КЛИЕНТА
    for (int i = 0; i < 32; i++) seed[i] = rand() & 0xFF;
    crypto_eddsa_key_pair(secret_key, public_key, seed);
    
    printf("=== КЛЮЧИ ДЛЯ КЛИЕНТА (вставь в client.c) ===\n");
    print_key("CLIENT_ID_SEC", secret_key, 64);
    printf("// Публичный ключ клиента для сервера:\n");
    print_key("EXPECTED_CLIENT_ID_PUB", public_key, 32);

    // 2. Генерируем пару для СЕРВЕРА
    for (int i = 0; i < 32; i++) seed[i] = rand() & 0xFF;
    crypto_eddsa_key_pair(secret_key, public_key, seed);
    
    printf("=== КЛЮЧИ ДЛЯ СЕРВЕРА (вставь в peer_server.c) ===\n");
    print_key("SERVER_ID_SEC", secret_key, 64);
    printf("// Публичный ключ сервера для клиента:\n");
    print_key("EXPECTED_SERVER_ID_PUB", public_key, 32);

    return 0;
}