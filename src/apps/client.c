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
#include "ksu_session.h"

static const int LOCAL_SERVER_PORT = 40000;
static const char *LOCAL_SERVER_IP = "192.168.122.1";

static void fill_random(uint8_t *buf, size_t len) {
    getrandom(buf, len, 0);
}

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
    int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) { perror("socket"); return 1; }

    struct sockaddr_in dst = {0};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(LOCAL_SERVER_PORT);
    inet_pton(AF_INET, LOCAL_SERVER_IP, &dst.sin_addr);

    uint8_t my_sec[64], my_pub[32];
    uint8_t srv_sec[64], srv_pub[32];
    if (load_id_key("keys/client.key", my_sec, my_pub) < 0) { close(sock); return 1; }
    if (load_id_key("keys/server.key", srv_sec, srv_pub) < 0) { close(sock); return 1; }
    (void)srv_sec;

    printf("[Client] Мой ID: ");
    for (int i = 0; i < 4; i++) printf("%02x", my_pub[i]);
    printf("... | Ожидаемый ID сервера: ");
    for (int i = 0; i < 4; i++) printf("%02x", srv_pub[i]);
    printf("...\n");

    uint8_t client_priv[32], client_pub[32];
    fill_random(client_priv, 32);

    uint8_t hello_packet[150];
    uint8_t hello_nonce[24];
    fill_random(hello_nonce, 24);

    int hello_len = ksu_client_hello(hello_packet, sizeof(hello_packet), client_priv, client_pub, my_sec, hello_nonce);
    if (hello_len < 0) { fprintf(stderr, "err\n"); close(sock); return 1; }

    sendto(sock, hello_packet, hello_len, 0, (struct sockaddr*)&dst, sizeof(dst));
    printf("[Client] Отправлен аутентифицированный ClientHello (%d байт)\n", hello_len);

    uint8_t buf[1024];
    struct sockaddr_in from;
    socklen_t fl = sizeof(from);

    ssize_t n = recvfrom(sock, buf, sizeof(buf), 0, (struct sockaddr*)&from, &fl);
    if (n < 133) { fprintf(stderr, "Слишком короткий ответ\n"); close(sock); return 1; }

    uint8_t shared_secret[32];
    if (ksu_client_finish(buf, n, client_priv, srv_pub, shared_secret) != 0) {
        fprintf(stderr, "❌ Неверная подпись сервера (MITM?)\n");
        close(sock); return 1;
    }
    printf("[Client] Рукопожатие завершено, ключ получен и аутентифицирован.\n");

    const char *msg = "Hello from social network!";
    uint8_t out_packet[4096];

    struct ksx_session ksx;
    ksx_session_init(&ksx, shared_secret);

    size_t pkt_len = ksx_session_pack(&ksx, KSX_TYPE_11,
                                  (const uint8_t*)msg, strlen(msg),
                                  out_packet, sizeof(out_packet));

    if (pkt_len < 0) { fprintf(stderr, "Ошибка упаковки\n"); close(sock); return 1; }

    sendto(sock, out_packet, pkt_len, 0, (struct sockaddr*)&dst, sizeof(dst));
    printf("[Client] Отправлено зашифрованное сообщение (%d байт)\n", pkt_len);
    
    // КРИТИЧЕСКИ ВАЖНО для UDP-тестов: даем ядру 1 секунду на реальную отправку пакета перед exit()
    sleep(1); 
    
    close(sock);
    return 0;
}