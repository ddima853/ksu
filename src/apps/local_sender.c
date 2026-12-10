#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <signal.h>
#include <net/if.h>
#include <sys/random.h>
#include <bpf/libbpf.h>
#include "common.h"
#include "server.skel.h"

static const int LISTEN_PORT       = 40000;
static const int TRANSLATOR_PORT   = 4443;
static const char *TRANSLATOR_IP   = "127.0.0.1";
static const int MY_ID_LEN         = 16;

static const char *NODE1_IP = "127.0.0.1";
static const int NODE1_PORT = 5001;
static const char *NODE2_IP = "127.0.0.1";
static const int NODE2_PORT = 5002;
static const char *NODE3_IP = "127.0.0.1";
static const int NODE3_PORT = 5003;

static volatile int running = 1;
static void sig(int s) { (void)s; running = 0; }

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

    struct bpf_link *link = bpf_program__attach_xdp(skel->progs.xdp_server, ifidx);
    if (!link) { 
        fprintf(stderr, "XDP attach failed\n"); 
        server_bpf__destroy(skel); 
        return 1; 
    }
    printf("eBPF loaded, XDP attached to lo\n");

    int sock_client = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in local;
    memset(&local, 0, sizeof(local));
    local.sin_family = AF_INET;
    local.sin_port   = htons(LISTEN_PORT);
    local.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(sock_client, (struct sockaddr*)&local, sizeof(local)) < 0) {
        perror("bind local");
        bpf_link__destroy(link);
        server_bpf__destroy(skel);
        close(sock_client);
        return 1;
    }

    int sock_node = socket(AF_INET, SOCK_DGRAM, 0);

    uint8_t id[MY_ID_LEN];
    memset(id, 0, MY_ID_LEN);
    id[0] = 0x01;
    
    uint8_t reg[1 + MY_ID_LEN];
    reg[0] = 0x01;
    memcpy(reg + 1, id, MY_ID_LEN);
    
    struct sockaddr_in trans_addr;
    memset(&trans_addr, 0, sizeof(trans_addr));
    trans_addr.sin_family = AF_INET;
    trans_addr.sin_port = htons(TRANSLATOR_PORT);
    inet_pton(AF_INET, TRANSLATOR_IP, &trans_addr.sin_addr);
    
    sendto(sock_node, reg, sizeof(reg), 0, (struct sockaddr*)&trans_addr, sizeof(trans_addr));
    printf("Registered on the translator, ID: %02x%02x...\n", id[0], id[1]);

    signal(SIGINT, sig);
    signal(SIGTERM, sig);

    uint8_t buf[65536];
    struct sockaddr_in client_addr;
    socklen_t client_len = sizeof(client_addr);
    int client_known = 0;
    uint8_t peer_id[MY_ID_LEN];
    memset(peer_id, 0, MY_ID_LEN);
    peer_id[0] = 0x42;

    printf("Local server (Node0) is ready\n");

    while (running) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(sock_client, &rfds);
        FD_SET(sock_node, &rfds);
        struct timeval tv = {1, 0};
        select((sock_client > sock_node ? sock_client : sock_node) + 1, &rfds, NULL, NULL, &tv);

        if (FD_ISSET(sock_client, &rfds)) {
            ssize_t n = recvfrom(sock_client, buf, sizeof(buf), 0, (struct sockaddr*)&client_addr, &client_len);
            if (n > 0) {
                client_known = 1;
                
                // [addr_Node1][addr_Node2][addr_Node3][addr_Translator][peer_id][KSU]
                uint8_t onion[65536];
                int offset = 0;
                
                // addr_Node1 (6 байт)
                onion[offset++] = 127; onion[offset++] = 0; onion[offset++] = 0; onion[offset++] = 1;
                onion[offset++] = (NODE1_PORT >> 8) & 0xFF; onion[offset++] = NODE1_PORT & 0xFF;
                
                // addr_Node2 (6 байт)
                onion[offset++] = 127; onion[offset++] = 0; onion[offset++] = 0; onion[offset++] = 1;
                onion[offset++] = (NODE2_PORT >> 8) & 0xFF; onion[offset++] = NODE2_PORT & 0xFF;
                
                // addr_Node3 (6 байт)
                onion[offset++] = 127; onion[offset++] = 0; onion[offset++] = 0; onion[offset++] = 1;
                onion[offset++] = (NODE3_PORT >> 8) & 0xFF; onion[offset++] = NODE3_PORT & 0xFF;
                
                // addr_Translator (6 байт)
                onion[offset++] = 127; onion[offset++] = 0; onion[offset++] = 0; onion[offset++] = 1;
                onion[offset++] = (TRANSLATOR_PORT >> 8) & 0xFF; onion[offset++] = TRANSLATOR_PORT & 0xFF;
                
                // peer_id (16 байт)
                memcpy(onion + offset, peer_id, MY_ID_LEN);
                offset += MY_ID_LEN;

                onion[offset++] = (n >> 8) & 0xFF;
                onion[offset++] = n & 0xFF;

                memcpy(onion + offset, buf, n);
                offset += n;
     
                uint16_t pad;
                getrandom(&pad, 2, 0);
                pad = pad % 65;
                getrandom(onion + offset, pad, 0);
                offset += pad;

                struct sockaddr_in node1_addr = {0};
                node1_addr.sin_family = AF_INET;
                node1_addr.sin_addr.s_addr = inet_addr(NODE1_IP);
                node1_addr.sin_port = htons(NODE1_PORT);
                
                sendto(sock_node, onion, offset, 0, (struct sockaddr*)&node1_addr, sizeof(node1_addr));
            }
        }


        if (FD_ISSET(sock_node, &rfds)) {
            ssize_t n = recvfrom(sock_node, buf, sizeof(buf), 0, NULL, NULL);
            if (n > 0 && client_known) {
                sendto(sock_client, buf, n, 0, (struct sockaddr*)&client_addr, client_len);
            }
        }
    }

    bpf_link__destroy(link);
    server_bpf__destroy(skel);
    close(sock_client);
    close(sock_node);
    return 0;
}