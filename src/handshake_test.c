#include <stdio.h>
#include <string.h>
#include "ksu_handshake.h"
#include "monocypher.h"
#include <stdlib.h>


int main() {
    printf("=== HANDSHAKE TEST ===\n\n");

    // Клиентская сторона
    uint8_t client_priv[32], client_pub[32];
    uint8_t client_shared[32];

    // Генерируем случайный приватный ключ клиента
    for (int i = 0; i < 32; i++) client_priv[i] = rand() & 0xFF;

    // Шаг 1: Клиент готовит пакет
    uint8_t packet[64];
    int packet_len = ksu_client_hello(packet, sizeof(packet), client_priv, client_pub);
    printf("[1] Клиент отправил пакет размером %d байт\n", packet_len);

    // Серверная сторона
    uint8_t server_shared[32];
    uint8_t response[64];
    int response_len = ksu_server_hello(packet, packet_len, response, sizeof(response), server_shared);
    printf("[2] Сервер обработал пакет и ответил пакетом размером %d байт\n", response_len);

    // Шаг 3: Клиент обрабатывает ответ сервера
    int res = ksu_client_finish(response, response_len, client_priv, client_shared);
    if (res != 0) {
        printf("ОШИБКА: Клиент не смог обработать ответ!\n");
        return 1;
    }

    // Проверяем, что секреты совпали
    if (memcmp(client_shared, server_shared, 32) == 0) {
        printf("[3] УСПЕХ! Общие секреты совпадают.\n");
    } else {
        printf("[3] ОШИБКА! Секреты не совпадают.\n");
    }

    return 0;
}