#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <time.h>

enum {
    MAX_PEERS        = 1024,
    ID_LEN           = 16,
    BUF_SIZE         = 65536,
    PEER_TIMEOUT_SEC = 120
};

struct peer {
	uint8_t id[ID_LEN];
	struct sockaddr_in addr;
	time_t last_seen;
};

struct peer peers[MAX_PEERS];
int n_peers = 0;

static int find_by_id(const uint8_t *id) {
	for (int i = 0; i < n_peers; i++) {
		if (memcmp(peers[i].id, id, ID_LEN) == 0) {
			return i;
		}
	}

	return -1;
}

static int find_by_addr(const struct sockaddr_in *a) {
    for (int i = 0; i < n_peers; i++) {
        if (peers[i].addr.sin_addr.s_addr == a->sin_addr.s_addr &&
            peers[i].addr.sin_port        == a->sin_port)
            return i;
    }
    return -1;
}

int main(int argc, char **argv) {
	if (argc < 2) {
        fprintf(stderr, "Usage: %s <port>\n", argv[0]);
        return 1;
    }

	int port = atoi(argv[1]);

	int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	if (sock < 0) { perror("socket"); return 1; }
	
	struct sockaddr_in saddr = {0};
	// smemset
	saddr.sin_family      = AF_INET;
    saddr.sin_addr.s_addr = INADDR_ANY; 
    saddr.sin_port        = htons(port);

	if (bind(sock, (struct sockaddr*)&saddr, sizeof(saddr)) < 0) {
		perror("bind");
		close(sock);
		return 1;
	}

	uint8_t buf[65536];
	// smemset ?
	
	for (;;) {
		fd_set rfds; 
		FD_ZERO(&rfds);
		FD_SET(sock, &rfds);
		struct timeval tv = {1, 0};
		select(sock + 1, &rfds, NULL, NULL, &tv);

		time_t now = time(NULL);

		for (int i = 0; i < n_peers; ) {
			if (now - peers[i].last_seen > PEER_TIMEOUT_SEC) {
				peers[i] = peers[--n_peers];
			} else {
				i++;
			} 
		}

		if (FD_ISSET(sock, &rfds)) {
			struct sockaddr_storage from;
			socklen_t fl = sizeof(from);
			ssize_t n = recvfrom(sock, buf, sizeof(buf), 0, (struct sockaddr*)&from, &fl);
            
			if (n < 1 + ID_LEN) continue; // warning

		    uint8_t  cmd  = buf[0];   
			uint8_t *id   = buf + 1; 
			uint8_t *data = buf + 1 + ID_LEN; 
			ssize_t  dlen = n - 1 - ID_LEN;  
			
			if (cmd == 0x01) {
				int idx = find_by_addr((struct sockaddr_in*)&from);
				if (idx < 0) {
					if (n_peers >= MAX_PEERS) continue;
					idx = n_peers++;
					peers[idx].addr = *(struct sockaddr_in*)&from;
				}
				memcpy(peers[idx].id, id, ID_LEN);
				peers[idx].last_seen = now;
				printf("[POINT] + peer %02x%02x...\n", id[0], id[1]);
			} else if (cmd == 0x02) {
				int dst = find_by_id(id);
				if (dst >= 0) {
					sendto(sock, data, dlen, 0, (struct sockaddr*)&peers[dst].addr, sizeof(peers[dst].addr));
				}
				int src = find_by_addr((struct sockaddr_in*)&from);
				if (src >= 0) peers[src].last_seen = now;
			} else {
				// onion 
				if (n >= 24 + ID_LEN + 2) {
					int dst = find_by_id(buf + 24); printf("[POINT] onion cmd=%02x peer=%02x%02x dst=%d n=%zd\n", buf[0], buf[24], buf[25], dst, n);
					if (dst >= 0) {
						sendto(sock, buf + 24 + ID_LEN, n - 24 - ID_LEN, 0,
						       (struct sockaddr*)&peers[dst].addr, sizeof(peers[dst].addr));
						printf("[POINT] -> onion %zd байт к peer %02x%02x\n",
						       n - 24 - ID_LEN, buf[24], buf[25]);
					}
					int src = find_by_addr((struct sockaddr_in*)&from);
					if (src >= 0) peers[src].last_seen = now;
				}
			}
		}
	}

	close(sock);
	return 0;
}
