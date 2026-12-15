#include "ksx_session.h"
#include "monocypher-ed25519.h"
#include <arpa/inet.h>
#include <openssl/sha.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

enum {
    MAX_PEERS = 1024,
    ID_LEN = 16,
    BUF_SIZE = 65536,
    PEER_TIMEOUT_SEC = 120,
    MAX_NAMES = 64,
    NAME_LEN = 64,
    KSX_TYPE_PUBLISH = 0x10,
    KSX_TYPE_FETCH = 0x20,
    KSX_TYPE_LIST = 0x21,
    NAMES_SERVICE_ID = 0x43
};

static const char TRANSLATOR_HASH[] =
    "a1b2c3d4e5f6789012345678901234567890abcdef";

static uint8_t SERVICE_KEY[32];

static char g_names[MAX_NAMES][NAME_LEN];
static int g_n_names = 0;

struct peer {
    uint8_t id[ID_LEN];
    struct sockaddr_in addr;
    time_t last_seen;
};

static struct peer peers[MAX_PEERS];
static int n_peers = 0;

static void derive_service_key(void) {
    SHA256((const unsigned char *)TRANSLATOR_HASH, strlen(TRANSLATOR_HASH),
           SERVICE_KEY);
}

static int find_by_id(const uint8_t *id) {
    for (int i = 0; i < n_peers; i++) {
        if (!memcmp(peers[i].id, id, ID_LEN)) {
            return i;
        }
    }
    return -1;
}

static int find_by_addr(const struct sockaddr_in *a) {
    for (int i = 0; i < n_peers; i++) {
        if (peers[i].addr.sin_addr.s_addr == a->sin_addr.s_addr &&
            peers[i].addr.sin_port == a->sin_port) {
            return i;
        }
    }
    return -1;
}

static void store_name(const uint8_t *d, int len) {
    if (len <= 0 || len >= NAME_LEN) {
        return;
    }

    for (int i = 0; i < g_n_names; i++) {
        if (!memcmp(g_names[i], d, (size_t)len)) {
            return;
        }
    }

    if (g_n_names >= MAX_NAMES) {
        return;
    }

    memcpy(g_names[g_n_names], d, (size_t)len);
    g_names[g_n_names][len] = '\0';
    g_n_names++;
    printf("[Names] + %s  (total %d)\n", g_names[g_n_names - 1], g_n_names);
}

static size_t build_list(uint8_t *out, size_t max) {
    size_t off = 0;
    for (int i = 0; i < g_n_names; i++) {
        size_t l = strlen(g_names[i]);
        if (off + l + 1 > max) {
            break;
        }
        memcpy(out + off, g_names[i], l + 1);
        off += l + 1;
    }
    return off;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);

    if (argc < 2) {
        fprintf(stderr, "Usage: %s <port>\n", argv[0]);
        return 1;
    }

    int port = atoi(argv[1]);

    int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) {
        perror("socket");
        return 1;
    }

    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = INADDR_ANY;
    sa.sin_port = htons(port);

    if (bind(sock, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        perror("bind");
        close(sock);
        return 1;
    }

    derive_service_key();
    printf("[Translator] SERVICE_KEY derived from TRANSLATOR_HASH\n");

    /* ── Ed25519 ключи (Monocypher 2.x API) ── */
    uint8_t seed[32];
    uint8_t pubkey[32];
    uint8_t privkey[64];

    FILE *kf = fopen("keys/translator_ed25519.key", "rb");
    if (!kf || fread(seed, 1, 32, kf) != 32) {
        perror("Cannot read keys/translator_ed25519.key");
        return 1;
    }
    fclose(kf);

    /* Monocypher 2.x: crypto_ed25519_key_pair(secret, public, seed) */
    crypto_ed25519_key_pair(privkey, pubkey, seed);

    char pub_path[512];
    snprintf(pub_path, sizeof(pub_path), "%s/ksu/keys/translator_ed25519.pub",
             getenv("HOME"));
    FILE *pf = fopen(pub_path, "wb");
    if (!pf) {
        perror("Cannot create public key file");
        return 1;
    }

    fwrite(pubkey, 1, 32, pf);
    fclose(pf);
    printf("[Translator] Public key saved to %s\n", pub_path);

    struct ksx_session name_ksx;
    ksx_session_init(&name_ksx, SERVICE_KEY);

    uint8_t buf[BUF_SIZE];

    for (;;) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(sock, &rfds);

        struct timeval tv = {1, 0};
        select(sock + 1, &rfds, NULL, NULL, &tv);

        time_t now = time(NULL);

        for (int i = 0; i < n_peers;) {
            if (now - peers[i].last_seen > PEER_TIMEOUT_SEC) {
                peers[i] = peers[--n_peers];
            } else {
                i++;
            }
        }

        if (!FD_ISSET(sock, &rfds)) {
            continue;
        }

        struct sockaddr_storage from;
        socklen_t fl = sizeof(from);

        ssize_t n =
            recvfrom(sock, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);

        if (n < 1 + ID_LEN) {
            continue;
        }

        uint8_t cmd = buf[0];
        uint8_t *id = buf + 1;
        uint8_t *data = buf + 1 + ID_LEN;
        ssize_t dlen = n - 1 - ID_LEN;

        if (cmd == 0x01) {
            int idx = find_by_addr((struct sockaddr_in *)&from);
            if (idx < 0) {
                if (n_peers >= MAX_PEERS) {
                    continue;
                }
                idx = n_peers++;
                peers[idx].addr = *(struct sockaddr_in *)&from;
            }
            memcpy(peers[idx].id, id, ID_LEN);
            peers[idx].last_seen = now;
            printf("[POINT] + peer %02x%02x...\n", id[0], id[1]);
        } else if (cmd == 0x02) {
            int dst = find_by_id(id);
            if (dst >= 0) {
                sendto(sock, data, dlen, 0, (struct sockaddr *)&peers[dst].addr,
                       sizeof(peers[dst].addr));
            }
            int src = find_by_addr((struct sockaddr_in *)&from);
            if (src >= 0) {
                peers[src].last_seen = now;
            }
        } else if (cmd == 0x17) {
            uint8_t rt;
            uint8_t pl[8192];

            int dl = ksx_session_unpack(&name_ksx, buf, (size_t)n, &rt, pl,
                                        sizeof(pl));
            if (dl < 0) {
                printf("[Names] дроп KSX (прямой)\n");
                continue;
            }

            if (rt == KSX_TYPE_PUBLISH) {
                store_name(pl, dl);
            } else if (rt == KSX_TYPE_FETCH) {
                uint8_t list[4096];
                size_t ll = build_list(list, sizeof(list));

                uint8_t pkt[8192 + 64 + 2];
                size_t p = ksx_session_pack(&name_ksx, KSX_TYPE_LIST, list, ll,
                                            pkt + 2, 8192);

                pkt[0] = (p >> 8) & 0xFF;
                pkt[1] = p & 0xFF;

                uint8_t sig[64];
                crypto_ed25519_sign(sig, privkey, pkt + 2, p);
                memcpy(pkt + 2 + p, sig, 64);
                p += 64 + 2;

                sendto(sock, pkt, p, 0, (struct sockaddr *)&from, fl);
                printf("[Names] отдал список (прямой): %d имён\n", g_n_names);
            }
        } else {
            if (n < 46 + ID_LEN + 2) {
                continue;
            }

            uint8_t *peer_id = buf + 46;

            if (peer_id[0] == NAMES_SERVICE_ID) {
                uint8_t rt;
                uint8_t pl[8192];

                int dl = ksx_session_unpack(
                    &name_ksx, buf + 64, (size_t)(n - 64), &rt, pl, sizeof(pl));
                if (dl < 0) {
                    printf("[Names] дроп KSX (onion)\n");
                    continue;
                }

                if (rt == KSX_TYPE_PUBLISH) {
                    store_name(pl, dl);
                } else if (rt == KSX_TYPE_FETCH) {
                    uint8_t list[4096];
                    size_t ll = build_list(list, sizeof(list));

                    uint8_t kp[8192];
                    size_t kl = ksx_session_pack(&name_ksx, KSX_TYPE_LIST, list,
                                                 ll, kp, sizeof(kp));

                    uint8_t rp[8192 + 64 + 2];
                    int ro = 0;

                    memcpy(rp + ro, buf + 6, 40);
                    ro += 40;

                    rp[ro++] = (kl >> 8) & 0xFF;
                    rp[ro++] = kl & 0xFF;

                    memcpy(rp + ro, kp, kl);
                    ro += (int)kl;

                    // ---

                    printf("[DEBUG] подписал %zu байт, первые 16: ", kl);
                    for (int i = 0; i < 16 && i < kl; i++)
                        printf("%02x ", kp[i]);
                    printf("\n");

                    // ---

                    uint8_t sig[64];
                    crypto_ed25519_sign(sig, privkey, kp, kl);

                    memcpy(rp + ro, sig, 64);
                    ro += 64;

                    struct sockaddr_in ra = {0};
                    ra.sin_family = AF_INET;
                    memcpy(&ra.sin_addr, buf, 4);
                    memcpy(&ra.sin_port, buf + 4, 2);

                    sendto(sock, rp, (size_t)ro, 0, (struct sockaddr *)&ra,
                           sizeof(ra));
                    printf("[Names] отдал список (onion): %d имён\n",
                           g_n_names);
                }
            } else {
                int dst = find_by_id(peer_id);
                if (dst >= 0) {
                    sendto(sock, buf + 62, (size_t)(n - 62), 0,
                           (struct sockaddr *)&peers[dst].addr,
                           sizeof(peers[dst].addr));
                }
            }

            int src = find_by_addr((struct sockaddr_in *)&from);
            if (src >= 0) {
                peers[src].last_seen = now;
            }
        }
    }

    close(sock);
    return 0;
}