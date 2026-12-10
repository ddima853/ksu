#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/select.h>

static const uint16_t TRANSLATOR_PORT   = 4443;
static const char *TRANSLATOR_IP        = "127.0.0.1";
static const uint16_t PEER_SERVER_PORT  = 40002;
static const uint16_t MY_LISTEN_PORT    = 40003;
static const int MY_ID_LEN              = 16;
static const int MAX_BUF_SIZE           = 65536;

int main() {
    int sock_trans = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock_trans < 0) { perror("socket trans"); return 1; }
    int sock_peer = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock_peer < 0) { perror("socket peer"); close(sock_trans); return 1; }

    struct sockaddr_in bind_peer = {0};
    bind_peer.sin_family = AF_INET;
    bind_peer.sin_addr.s_addr = INADDR_ANY;
    bind_peer.sin_port = htons(MY_LISTEN_PORT);
    int on = 1;
    setsockopt(sock_peer, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    if (bind(sock_peer, (struct sockaddr*)&bind_peer, sizeof(bind_peer)) < 0) {
        perror("bind peer"); close(sock_trans); close(sock_peer); return 1;
    }

    struct sockaddr_in trans = {0};
    trans.sin_family = AF_INET;
    trans.sin_port = htons(TRANSLATOR_PORT);
    inet_pton(AF_INET, TRANSLATOR_IP, &trans.sin_addr);

    uint8_t id[MY_ID_LEN]; memset(id, 0, MY_ID_LEN); id[0] = 0x42;
    uint8_t reg[1 + MY_ID_LEN]; reg[0] = 0x01; memcpy(reg + 1, id, MY_ID_LEN);
    sendto(sock_trans, reg, sizeof(reg), 0, (struct sockaddr*)&trans, sizeof(trans));
    printf("Local Server (Receiver) registered with ID 0x42\n");

    struct sockaddr_in peer_addr = {0};
    peer_addr.sin_family = AF_INET;
    peer_addr.sin_port = htons(PEER_SERVER_PORT);
    inet_pton(AF_INET, "127.0.0.1", &peer_addr.sin_addr);

    uint8_t buf[MAX_BUF_SIZE];
    printf("Bridge started: Translator <-> Peer Server (%d)\n", PEER_SERVER_PORT);

    for (;;) {
        fd_set rfds; FD_ZERO(&rfds);
        FD_SET(sock_trans, &rfds); FD_SET(sock_peer, &rfds);
        int max_fd = (sock_trans > sock_peer) ? sock_trans : sock_peer;
        struct timeval tv = {1, 0};
        int ret = select(max_fd + 1, &rfds, NULL, NULL, &tv);
        if (ret <= 0) continue;

        if (FD_ISSET(sock_trans, &rfds)) {
            ssize_t n = recvfrom(sock_trans, buf, sizeof(buf), 0, NULL, NULL);
            if (n >= 2) {
                uint16_t real_ksu_len = (buf[0] << 8) | buf[1];
                printf("[DEBUG Receiver] От транслятора: всего %zd байт, real_ksu_len = %u\n", n, real_ksu_len);
                
                if ((size_t)(2 + real_ksu_len) <= (size_t)n) {
                    printf("[DEBUG Receiver] Отправляю %u чистых байт в peer_server\n", real_ksu_len);
                    sendto(sock_peer, buf + 2, real_ksu_len, 0, (struct sockaddr*)&peer_addr, sizeof(peer_addr));
                } else {
                    printf("[DEBUG Receiver] ДРОП: 2 + %u > %zd\n", real_ksu_len, n);
                }
            }
        }

        if (FD_ISSET(sock_peer, &rfds)) {
            ssize_t n = recvfrom(sock_peer, buf, sizeof(buf), 0, NULL, NULL);
            if (n > 0) {
                uint8_t out[MAX_BUF_SIZE + 1 + MY_ID_LEN];
                out[0] = 0x02; memset(out + 1, 0, MY_ID_LEN); out[1] = 0x01;
                memcpy(out + 1 + MY_ID_LEN, buf, n);
                sendto(sock_trans, out, 1 + MY_ID_LEN + n, 0, (struct sockaddr*)&trans, sizeof(trans));
            }
        }
    }
    close(sock_trans); close(sock_peer); return 0;
}