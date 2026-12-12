#include "common.h"
#include "server.skel.h"
#include <arpa/inet.h>
#include <bpf/libbpf.h>
#include <net/if.h>
#include <openssl/sha.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

static const int MSG_PORT = 40000;
static const int NAMES_PORT = 40001;
static const int REPLY_PORT = 40004; /* names-ответ через reply-маршрут */
static const int TRANSLATOR_PORT = 4443;
static const char *TRANSLATOR_IP = "192.168.122.74"; // было 127.0.0.1
static const int MY_ID_LEN = 16;

static const char *NODE1_IP = "127.0.0.1";
static const int NODE1_PORT = 5001;
static const char *NODE2_IP = "127.0.0.1";
static const int NODE2_PORT = 5002;
static const char *NODE3_IP = "127.0.0.1";
static const int NODE3_PORT = 5003;

static volatile int running = 1;
static void sig(int s) {
    (void)s;
    running = 0;
}

static const char SENDER_SECRET[] = "sender_secret_key_2024";
static uint8_t SENDER_KEY[32];
static void derive_sender_key(void) {
    SHA256((const unsigned char *)SENDER_SECRET, strlen(SENDER_SECRET),
           SENDER_KEY);
}
static void xor_address(uint8_t *addr, const uint8_t *key,
                        const uint8_t *nonce) {
    uint8_t mask[32];
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    SHA256_Update(&ctx, key, 32);
    SHA256_Update(&ctx, nonce, 16);
    SHA256_Final(mask, &ctx);
    for (int i = 0; i < 6; i++)
        addr[i] ^= mask[i];
}

static int bind_udp(int port, struct sockaddr_in *out) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0)
        return -1;
    out->sin_family = AF_INET;
    out->sin_port = htons(port);
    out->sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(s, (struct sockaddr *)out, sizeof(*out)) < 0) {
        close(s);
        return -1;
    }
    return s;
}

int main(void) {
    struct server_bpf *skel = server_bpf__open_and_load();
    if (!skel) {
        fprintf(stderr, "eBPF load failed\n");
        return 1;
    }
    int ifidx = if_nametoindex("lo");
    if (!ifidx) {
        perror("if_nametoindex");
        server_bpf__destroy(skel);
        return 1;
    }
    struct bpf_link *link =
        bpf_program__attach_xdp(skel->progs.xdp_server, ifidx);
    if (!link) {
        fprintf(stderr, "XDP attach failed\n");
        server_bpf__destroy(skel);
        return 1;
    }
    printf("eBPF loaded, XDP attached to lo\n");

    struct sockaddr_in a_msg, a_names, a_reply;
    int sock_msg = bind_udp(MSG_PORT, &a_msg);
    int sock_names = bind_udp(NAMES_PORT, &a_names);
    int sock_reply = bind_udp(REPLY_PORT, &a_reply);
    if (sock_msg < 0 || sock_names < 0 || sock_reply < 0) {
        perror("bind");
        return 1;
    }

    derive_sender_key();
    printf("[Sender] SENDER_KEY derived\n");

    int sock_node = socket(AF_INET, SOCK_DGRAM, 0);

    uint8_t id[MY_ID_LEN];
    memset(id, 0, MY_ID_LEN);
    id[0] = 0x01;
    uint8_t reg[1 + MY_ID_LEN];
    reg[0] = 0x01;
    memcpy(reg + 1, id, MY_ID_LEN);
    struct sockaddr_in trans_addr = {0};
    trans_addr.sin_family = AF_INET;
    trans_addr.sin_port = htons(TRANSLATOR_PORT);
    inet_pton(AF_INET, TRANSLATOR_IP, &trans_addr.sin_addr);
    sendto(sock_node, reg, sizeof(reg), 0, (struct sockaddr *)&trans_addr,
           sizeof(trans_addr));
    printf("Registered on the translator, ID: %02x%02x...\n", id[0], id[1]);

    signal(SIGINT, sig);
    signal(SIGTERM, sig);
    printf("Local server ready: msg=%d, names=%d, reply=%d\n", MSG_PORT,
           NAMES_PORT, REPLY_PORT);

    uint8_t buf[65536];
    struct sockaddr_in client_addr_msg = {0};
    socklen_t client_len_msg = sizeof(client_addr_msg);
    int msg_known = 0;

    while (running) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(sock_msg, &rfds);
        FD_SET(sock_names, &rfds);
        FD_SET(sock_node, &rfds);
        FD_SET(sock_reply, &rfds);
        int mx = sock_msg;
        if (sock_names > mx)
            mx = sock_names;
        if (sock_node > mx)
            mx = sock_node;
        if (sock_reply > mx)
            mx = sock_reply;
        struct timeval tv = {1, 0};
        select(mx + 1, &rfds, NULL, NULL, &tv);

        struct {
            int fd;
            uint8_t pid;
            const char *lbl;
        } src[] = {{sock_msg, 0x42, "msg"}, {sock_names, 0x43, "names"}};
        for (int s = 0; s < 2; s++) {
            if (!FD_ISSET(src[s].fd, &rfds))
                continue;
            struct sockaddr_in ca;
            socklen_t cl = sizeof(ca);
            ssize_t n = recvfrom(src[s].fd, buf, sizeof(buf), 0,
                                 (struct sockaddr *)&ca, &cl);
            if (n <= 0)
                continue;
            if (s == 0) {
                memcpy(&client_addr_msg, &ca, sizeof(ca));
                client_len_msg = cl;
                msg_known = 1;
            }

            uint8_t onion[65536];
            int off = 0;
            /* forward A2 A3 AT */
            /* A2 */
            onion[off++] = 127;
            onion[off++] = 0;
            onion[off++] = 0;
            onion[off++] = 1;
            onion[off++] = (NODE2_PORT >> 8) & 0xFF;
            onion[off++] = NODE2_PORT & 0xFF;
            /* A3 */
            onion[off++] = 127;
            onion[off++] = 0;
            onion[off++] = 0;
            onion[off++] = 1;
            onion[off++] = (NODE3_PORT >> 8) & 0xFF;
            onion[off++] = NODE3_PORT & 0xFF;
            /* AT = TRANSLATOR_IP:TRANSLATOR_PORT */
            struct in_addr trans_ip;
            inet_pton(AF_INET, TRANSLATOR_IP, &trans_ip);
            memcpy(onion + off, &trans_ip.s_addr, 4);
            off += 4;
            onion[off++] = (TRANSLATOR_PORT >> 8) & 0xFF;
            onion[off++] = TRANSLATOR_PORT & 0xFF;
            /* reply A3 A2 A1 AS_sender(=40004) */
            /* A3 = реальный IP Arch, чтобы translator на Ubuntu достучался до
             * node3 */
            onion[off++] = 192;
            onion[off++] = 168;
            onion[off++] = 122;
            onion[off++] = 1;
            onion[off++] = (NODE3_PORT >> 8) & 0xFF;
            onion[off++] = NODE3_PORT & 0xFF;
            /* A2 */
            onion[off++] = 192;
            onion[off++] = 168;
            onion[off++] = 122;
            onion[off++] = 1;
            onion[off++] = (NODE2_PORT >> 8) & 0xFF;
            onion[off++] = NODE2_PORT & 0xFF;
            /* A1 */
            onion[off++] = 192;
            onion[off++] = 168;
            onion[off++] = 122;
            onion[off++] = 1;
            onion[off++] = (NODE1_PORT >> 8) & 0xFF;
            onion[off++] = NODE1_PORT & 0xFF;
            /* AS_sender = local_sender, читает node1 на Arch → localhost ок */
            uint32_t rip = htonl(INADDR_LOOPBACK);
            uint16_t rport = htons(REPLY_PORT);
            memcpy(onion + off, &rip, 4);
            off += 4;
            memcpy(onion + off, &rport, 2);
            off += 2;

            /* AS_enc + nonce */
            uint8_t nonce[16];
            getrandom(nonce, 16, 0);
            uint8_t as[6];
            memcpy(as, &ca.sin_addr, 4);
            memcpy(as + 4, &ca.sin_port, 2);
            xor_address(as, SENDER_KEY, nonce);
            memcpy(onion + off, as, 6);
            off += 6;
            memcpy(onion + off, nonce, 16);
            off += 16;

            /* peer_id */
            uint8_t pid[MY_ID_LEN];
            memset(pid, 0, MY_ID_LEN);
            pid[0] = src[s].pid;
            memcpy(onion + off, pid, MY_ID_LEN);
            off += MY_ID_LEN;

            /* len + payload */
            onion[off++] = (n >> 8) & 0xFF;
            onion[off++] = n & 0xFF;
            memcpy(onion + off, buf, n);
            off += n;

            uint16_t pad;
            getrandom(&pad, 2, 0);
            pad %= 65;
            getrandom(onion + off, pad, 0);
            off += pad;

            struct sockaddr_in n1 = {0};
            n1.sin_family = AF_INET;
            n1.sin_addr.s_addr = inet_addr(NODE1_IP);
            n1.sin_port = htons(NODE1_PORT);
            sendto(sock_node, onion, off, 0, (struct sockaddr *)&n1,
                   sizeof(n1));
            printf("[%s] forwarded %zd bytes, peer_id=%02x\n", src[s].lbl, n,
                   src[s].pid);
        }

        /* msg-ответ через cmd 0x02 → sock_node → пересылаем как есть */
        if (FD_ISSET(sock_node, &rfds)) {
            ssize_t n = recvfrom(sock_node, buf, sizeof(buf), 0, NULL, NULL);
            if (n > 0 && msg_known)
                sendto(sock_msg, buf, n, 0, (struct sockaddr *)&client_addr_msg,
                       client_len_msg);
        }

        /* names-ответ через reply-маршрут → sock_reply → [AS_enc][nonce][KSX]
         */
        if (FD_ISSET(sock_reply, &rfds)) {
            ssize_t n = recvfrom(sock_reply, buf, sizeof(buf), 0, NULL, NULL);
            if (n <= 6 + 16)
                continue;
            uint8_t *as_enc = buf, *nonce = buf + 6, *payload = buf + 22;
            size_t plen = n - 22;
            uint8_t as[6];
            memcpy(as, as_enc, 6);
            xor_address(as, SENDER_KEY, nonce);
            struct sockaddr_in ca = {0};
            ca.sin_family = AF_INET;
            memcpy(&ca.sin_addr, as, 4);
            memcpy(&ca.sin_port, as + 4, 2);
            sendto(sock_names, payload, plen, 0, (struct sockaddr *)&ca,
                   sizeof(ca));
        }
    }
    bpf_link__destroy(link);
    server_bpf__destroy(skel);
    close(sock_msg);
    close(sock_names);
    close(sock_reply);
    close(sock_node);
    return 0;
}