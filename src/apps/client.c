#include "ksu_handshake.h"
#include "ksu_protocol.h"
#include "ksx_session.h"
#include "monocypher-ed25519.h"
#include "monocypher.h"
#include <arpa/inet.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static const int LOCAL_SERVER_PORT = 40000;
static const char *LOCAL_SERVER_IP = "192.168.122.1";

static const char TRANSLATOR_HASH[] =
    "a1b2c3d4e5f6789012345678901234567890abcdef";
static const int TRANSLATOR_PORT = 40001;
static const char *TRANSLATOR_IP = "192.168.122.1";

static uint8_t SERVICE_KEY[32];

#define KSX_TYPE_PUBLISH 0x10
#define KSX_TYPE_FETCH 0x20
#define KSX_TYPE_LIST 0x21

static void derive_service_key(void) {
    SHA256((const unsigned char *)TRANSLATOR_HASH, strlen(TRANSLATOR_HASH),
           SERVICE_KEY);
}

static void fill_random(uint8_t *buf, size_t len) { getrandom(buf, len, 0); }

static int load_id_key(const char *path, uint8_t sec_out[64],
                       uint8_t pub_out[32]) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        perror(path);
        return -1;
    }
    if (fread(sec_out, 64, 1, f) != 1 || fread(pub_out, 32, 1, f) != 1) {
        fprintf(stderr, "Файл %s битый или слишком короткий\n", path);
        fclose(f);
        return -1;
    }
    fclose(f);
    return 0;
}

static int names_service(const char *mode, const char *name,
                         const uint8_t *pubkey) {
    int ts = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (ts < 0) {
        perror("socket names");
        return 1;
    }

    struct sockaddr_in ta = {0};
    ta.sin_family = AF_INET;
    ta.sin_port = htons(TRANSLATOR_PORT);
    inet_pton(AF_INET, TRANSLATOR_IP, &ta.sin_addr);

    derive_service_key();
    struct ksx_session tk;
    ksx_session_init(&tk, SERVICE_KEY);

    if (strcmp(mode, "npub") == 0) {
        uint8_t ksx_payload[8192];
        size_t ksx_len =
            ksx_session_pack(&tk, KSX_TYPE_PUBLISH, (const uint8_t *)name,
                             strlen(name), ksx_payload, sizeof(ksx_payload));
        sendto(ts, ksx_payload, ksx_len, 0, (struct sockaddr *)&ta, sizeof(ta));
        printf("[Client] опубликовал имя в translator: %s\n", name);
        sleep(1);
    } else {
        uint8_t dummy = 0;
        uint8_t ksx_payload[8192];
        size_t ksx_len = ksx_session_pack(&tk, KSX_TYPE_FETCH, &dummy, 1,
                                          ksx_payload, sizeof(ksx_payload));
        sendto(ts, ksx_payload, ksx_len, 0, (struct sockaddr *)&ta, sizeof(ta));

        struct timeval tv = {5, 0};
        setsockopt(ts, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        uint8_t rb[8192 + 64];
        struct sockaddr_in rf;
        socklen_t rl = sizeof(rf);
        ssize_t rn =
            recvfrom(ts, rb, sizeof(rb), 0, (struct sockaddr *)&rf, &rl);
        if (rn <= 0) {
            printf("[Client] таймаут: список не пришёл\n");
            close(ts);
            return 1;
        }

        if (rn < 64) {
            printf("[Client] ответ слишком короткий (%zd байт)\n", rn);
            close(ts);
            return 1;
        }

        // Читаем длину KSX из первых 2 байт
        if (rn < 2) {
            printf("[Client] ответ слишком короткий\n");
            close(ts);
            return 1;
        }
        uint16_t ksx_len = (rb[0] << 8) | rb[1];
        uint8_t *ksx_data = rb + 2;

        // Проверяем что подпись влезает
        if (rn < 2 + ksx_len + 64) {
            printf("[Client] пакет повреждён (rn=%zd ksx_len=%u)\n", rn,
                   ksx_len);
            close(ts);
            return 1;
        }

        uint8_t *signature = ksx_data + ksx_len;

        if (crypto_ed25519_check(signature, pubkey, ksx_data, ksx_len) != 0) {
            printf("[Client] ПОДПИСЬ НЕВЕРНА! Ответ поддельный\n");
            close(ts);
            return 1;
        }

        uint8_t rt;
        uint8_t rd[8192];
        int dl =
            ksx_session_unpack(&tk, ksx_data, ksx_len, &rt, rd, sizeof(rd));
        if (dl < 0 || rt != KSX_TYPE_LIST) {
            printf("[Client] битый ответ (rt=%02x dl=%d)\n", rt, dl);
            close(ts);
            return 1;
        }

        printf("[Client] список имён из translator:\n");
        for (uint8_t *p = rd; p < rd + dl && *p; p += strlen((char *)p) + 1)
            printf("   - %s\n", p);
    }

    close(ts);
    return 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);

    uint8_t pubkey[32];
    FILE *f = fopen("keys/translator_ed25519.pub", "rb");
    if (!f || fread(pubkey, 1, 32, f) != 32) {
        fprintf(stderr, "Cannot load translator public key\n");
        if (f)
            fclose(f);
        return 1;
    }
    fclose(f);

    const char *mode = (argc > 1) ? argv[1] : "msg";
    const char *name = (argc > 2) ? argv[2] : "anon";

    if (strcmp(mode, "npub") == 0 || strcmp(mode, "nget") == 0)
        return names_service(mode, name, pubkey);

    int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) {
        perror("socket");
        return 1;
    }

    struct sockaddr_in dst = {0};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(LOCAL_SERVER_PORT);
    inet_pton(AF_INET, LOCAL_SERVER_IP, &dst.sin_addr);

    uint8_t my_sec[64], my_pub[32];
    uint8_t srv_sec[64], srv_pub[32];
    if (load_id_key("keys/client.key", my_sec, my_pub) < 0) {
        close(sock);
        return 1;
    }
    if (load_id_key("keys/server.key", srv_sec, srv_pub) < 0) {
        close(sock);
        return 1;
    }
    (void)srv_sec;

    printf("[Client] Мой ID: ");
    for (int i = 0; i < 4; i++)
        printf("%02x", my_pub[i]);
    printf("... | Ожидаемый ID сервера: ");
    for (int i = 0; i < 4; i++)
        printf("%02x", srv_pub[i]);
    printf("...\n");

    uint8_t client_priv[32], client_pub[32];
    fill_random(client_priv, 32);

    uint8_t hello_packet[150];
    uint8_t hello_nonce[24];
    fill_random(hello_nonce, 24);

    int hello_len =
        ksu_client_hello(hello_packet, sizeof(hello_packet), client_priv,
                         client_pub, my_sec, hello_nonce);
    if (hello_len < 0) {
        fprintf(stderr, "err\n");
        close(sock);
        return 1;
    }

    sendto(sock, hello_packet, hello_len, 0, (struct sockaddr *)&dst,
           sizeof(dst));
    printf("[Client] Отправлен аутентифицированный ClientHello (%d байт)\n",
           hello_len);

    uint8_t buf[1024];
    struct sockaddr_in from;
    socklen_t fl = sizeof(from);

    ssize_t n =
        recvfrom(sock, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);
    if (n < 133) {
        fprintf(stderr, "Слишком короткий ответ\n");
        close(sock);
        return 1;
    }

    uint8_t shared_secret[32];
    if (ksu_client_finish(buf, n, client_priv, srv_pub, shared_secret) != 0) {
        fprintf(stderr, "Неверная подпись сервера (MITM?)\n");
        close(sock);
        return 1;
    }
    printf(
        "[Client] Рукопожатие завершено, ключ получен и аутентифицирован.\n");

    const char *msg = "Hello from social network!";
    uint8_t out_packet[4096];

    struct ksx_session ksx;
    ksx_session_init(&ksx, shared_secret);

    size_t pkt_len =
        ksx_session_pack(&ksx, KSX_TYPE_11, (const uint8_t *)msg, strlen(msg),
                         out_packet, sizeof(out_packet));
    if (pkt_len < 0) {
        fprintf(stderr, "Ошибка упаковки\n");
        close(sock);
        return 1;
    }

    sendto(sock, out_packet, pkt_len, 0, (struct sockaddr *)&dst, sizeof(dst));
    printf("[Client] Отправлено зашифрованное сообщение (%zu байт)\n", pkt_len);

    sleep(1);
    close(sock);
    return 0;
}