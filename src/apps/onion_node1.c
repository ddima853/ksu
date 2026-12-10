#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/random.h>

static const int LISTEN_PORT = 5001;
static const char *NEXT_IP = "127.0.0.1";
static const int NEXT_PORT = 5002;

int main() {
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) { perror("socket"); return 1; }

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(LISTEN_PORT);
    if (bind(sock, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        perror("bind"); close(sock); return 1;
    }

    struct sockaddr_in next_addr = {0};
    next_addr.sin_family = AF_INET;
    next_addr.sin_port = htons(NEXT_PORT);
    inet_pton(AF_INET, NEXT_IP, &next_addr.sin_addr);

    uint8_t buf[65536];
    printf("🧅 Node1 listening on %d -> %s:%d\n", LISTEN_PORT, NEXT_IP, NEXT_PORT);

    while (1) {
        ssize_t n = recvfrom(sock, buf, sizeof(buf), 0, NULL, NULL);
        if (n <= 0) continue;

        uint16_t delay_ms;
        getrandom(&delay_ms, 2, 0);
        delay_ms = (delay_ms % 150) + 10;
        usleep(delay_ms * 1000);

        uint16_t pad;
        getrandom(&pad, 2, 0);
        pad = pad % 65;

        uint8_t out[65536];
        memcpy(out, buf, n);
        getrandom(out + n, pad, 0);

        sendto(sock, out, n + pad, 0, (struct sockaddr*)&next_addr, sizeof(next_addr));
    }

    close(sock);
    return 0;
}