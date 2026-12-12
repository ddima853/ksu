#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <unistd.h>

static const int LISTEN_PORT =
    5003; /* 5001 для node1, 5002 для node2, 5003 для node3 */

int main() {
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        perror("socket");
        return 1;
    }

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(LISTEN_PORT);
    if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(sock);
        return 1;
    }

    uint8_t buf[65536];
    printf("🧅 Node listening on %d\n", LISTEN_PORT);

    while (1) {
        ssize_t n = recvfrom(sock, buf, sizeof(buf), 0, NULL, NULL);
        if (n <= 6)
            continue; /* пакет слишком короткий */

        /* Случайная задержка */
        uint16_t delay_ms;
        getrandom(&delay_ms, 2, 0);
        delay_ms = (delay_ms % 150) + 10;
        usleep(delay_ms * 1000);

        /* Читаем адрес следующей точки из первых 6 байт */
        uint8_t next_ip[4];
        uint16_t next_port;
        memcpy(next_ip, buf, 4);
        memcpy(&next_port, buf + 4, 2);
        next_port = ntohs(next_port);

        /* Сдвигаем пакет на 6 байт (убираем свой адрес) */
        memmove(buf, buf + 6, n - 6);
        n -= 6;

        /* Добавляем паддинг */
        uint16_t pad;
        getrandom(&pad, 2, 0);
        pad = pad % 65;
        getrandom(buf + n, pad, 0);
        n += pad;

        /* Отправляем по адресу из пакета */
        struct sockaddr_in next_addr = {0};
        next_addr.sin_family = AF_INET;
        memcpy(&next_addr.sin_addr, next_ip, 4);
        next_addr.sin_port = htons(next_port);

        sendto(sock, buf, n, 0, (struct sockaddr *)&next_addr,
               sizeof(next_addr));
    }

    close(sock);
    return 0;
}