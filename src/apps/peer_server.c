#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include "ksu_protocol.h"
#include "ksu_handshake.h"
#include "monocypher.h"
#include <sys/random.h>
#include "ksx_session.h"

static const uint16_t SERVER_PORT = 40002;

static int load_id_key(const char *path, uint8_t sec_out[64], uint8_t pub_out[32]) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); return -1; }
    if (fread(sec_out, 64, 1, f) != 1 || fread(pub_out, 32, 1, f) != 1) {
        fprintf(stderr, "Файл %s битый или слишком короткий\n", path);
        fclose(f); return -1;
    }
    fclose(f); return 0;
}

int main() {
    setvbuf(stdout, NULL, _IONBF, 0);   // stdout без буфера, printf летит сразу
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) { perror("socket"); return 1; }

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(SERVER_PORT);
    if (bind(sock, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        perror("bind"); close(sock); return 1;
    }

    uint8_t my_sec[64], my_pub[32];
    uint8_t cli_sec[64], cli_pub[32];
    if (load_id_key("keys/server.key", my_sec, my_pub) < 0) { close(sock); return 1; }
    if (load_id_key("keys/client.key", cli_sec, cli_pub) < 0) { close(sock); return 1; }
    (void)cli_sec;

    printf("[Server] Ожидание на порту %d...\n", SERVER_PORT);

    uint8_t buf[1024];
    struct sockaddr_in from;
    socklen_t fl = sizeof(from);

    ssize_t n = recvfrom(sock, buf, sizeof(buf), 0, (struct sockaddr*)&from, &fl);
    if (n < 133) { fprintf(stderr, "Слишком короткий пакет рукопожатия (ожидалось 133, получено %zd)\n", n); close(sock); return 1; }

    uint8_t server_x25519_priv[32], server_x25519_pub[32];
    uint8_t resp_nonce[24];
    uint8_t shared_secret[32];
    uint8_t response[150];

    getrandom(server_x25519_priv, 32, 0);
    getrandom(resp_nonce, 24, 0);

    int resp_len = ksu_server_hello(buf, n, response, sizeof(response), server_x25519_priv, server_x25519_pub, my_sec, cli_pub, resp_nonce, shared_secret);

    if (resp_len == -2) { fprintf(stderr, "❌ ОТВЕРГНУТО: Неверная подпись клиента\n"); close(sock); return 1; }
    if (resp_len < 0) { fprintf(stderr, "Ошибка формирования ServerHello\n"); close(sock); return 1; }

    sendto(sock, response, resp_len, 0, (struct sockaddr*)&from, sizeof(from));
    printf("[Server] Подпись клиента верна. ServerHello отправлен, секрет вычислен.\n");

    printf("[Server] Ожидание data-пакета...\n");
    n = recvfrom(sock, buf, sizeof(buf), 0, (struct sockaddr*)&from, &fl);
    if (n < 0) { perror("recvfrom"); close(sock); return 1; }
    
    printf("[DEBUG] Server получил %zd байт\n", n);

    uint8_t out_type;
    uint8_t out_payload[4096];

    struct ksx_session ksx;
    ksx_session_init(&ksx, shared_secret);

    int data_len = ksx_session_unpack(&ksx, buf, n,
                                  &out_type, out_payload, sizeof(out_payload));

    if (data_len < 0) {
        fprintf(stderr, "Ошибка расшифровки KSX\n");
        close(sock); return 1;
    }

    printf("[Server] Получено сообщение: %.*s\n", data_len, out_payload);

    close(sock);
    return 0;
}