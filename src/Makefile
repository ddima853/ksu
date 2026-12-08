# ═══════════════════════════════════════════════════════════════
#  KSU + eBPF-мосты — единый Makefile (лежит в ~/ksu/src)
# ═══════════════════════════════════════════════════════════════

KSU_DIR     := $(HOME)/ksu/src
EBPF_DIR    := $(HOME)/kryo-arch/ebpf-server
SECUREC_DIR := $(HOME)/libs/SecureC
SECUREC_LIB := $(SECUREC_DIR)/libsecurec.a

CC     := gcc

# Автоматически находим все папки include внутри модулей (smemset/include, scalloc/include и т.д.)
SECUREC_INC_DIRS := $(wildcard $(SECUREC_DIR)/*/include)
SECUREC_INC_FLAGS := $(addprefix -I, $(SECUREC_INC_DIRS))

# Передаём все пути include в CFLAGS
CFLAGS := -O2 -Wall -Wextra $(SECUREC_INC_FLAGS)

# Находим все .c файлы внутри подпапок src каждого модуля
SECUREC_SRC := $(wildcard $(SECUREC_DIR)/*/src/*.c)
SECUREC_OBJ := $(SECUREC_SRC:.c=.o)

# исходники протокола
KSU_SRC := $(KSU_DIR)/ksu_protocol.c \
           $(KSU_DIR)/ksu_handshake.c \
           $(KSU_DIR)/monocypher.c

.PHONY: all clean update_securec build_securec_archive

all: $(SECUREC_LIB) client peer_server translator local_receiver local_sender

# ── Авто-скачивание и сборка SecureC в статическую библиотеку ──
$(SECUREC_DIR):
	git clone https://github.com/ddima853/SecureC $(SECUREC_DIR)

$(SECUREC_LIB): | $(SECUREC_DIR)
	$(MAKE) build_securec_archive

build_securec_archive: $(SECUREC_OBJ)
	ar rcs $(SECUREC_LIB) $^

$(SECUREC_DIR)/%.o: $(SECUREC_DIR)/%.c
	$(CC) $(CFLAGS) -c $< -o $@

# Обновление библиотеки с GitHub и пересборка архива
update_securec:
	git -C $(SECUREC_DIR) pull
	rm -f $(SECUREC_OBJ) $(SECUREC_LIB)
	$(MAKE) $(SECUREC_LIB)

# ── KSU-приложения ─────────────────────────────────────────────
client: $(KSU_DIR)/client.c $(KSU_SRC) $(SECUREC_LIB)
	$(CC) $(CFLAGS) -I$(KSU_DIR) $^ -o $@

peer_server: $(KSU_DIR)/peer_server.c $(KSU_SRC) $(SECUREC_LIB)
	$(CC) $(CFLAGS) -I$(KSU_DIR) $^ -o $@

# ── Сетевые мосты без eBPF ─────────────────────────────────────
translator: $(EBPF_DIR)/public_udp_point.c $(SECUREC_LIB)
	$(CC) $(CFLAGS) $^ -o $@

local_receiver: $(EBPF_DIR)/local_server_recv.c $(SECUREC_LIB)
	$(CC) $(CFLAGS) $^ -o $@

# ── Local Sender ПОЛНЫЙ вариант (с eBPF-скелетом) ──────────────
local_sender: $(EBPF_DIR)/local_server.c $(EBPF_DIR)/server.skel.h $(SECUREC_LIB)
	$(CC) $(CFLAGS) -I$(EBPF_DIR) $(EBPF_DIR)/local_server.c $(SECUREC_LIB) -o $@ -lbpf -lelf -lz

gen_keys: gen_keys.c monocypher.c $(SECUREC_LIB)
	$(CC) $(CFLAGS) $^ -o $@

onion_node1: $(EBPF_DIR)/onion_node1.c $(SECUREC_LIB)
	$(CC) $(CFLAGS) $^ -o $@

onion_node2: $(EBPF_DIR)/onion_node2.c $(SECUREC_LIB)
	$(CC) $(CFLAGS) $^ -o $@

onion_node3: $(EBPF_DIR)/onion_node3.c $(SECUREC_LIB)
	$(CC) $(CFLAGS) $^ -o $@

# ── генерация eBPF-скелета ─────────────────────────────────────
$(EBPF_DIR)/vmlinux.h:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@

$(EBPF_DIR)/server.bpf.o: $(EBPF_DIR)/server.bpf.c $(EBPF_DIR)/common.h $(EBPF_DIR)/vmlinux.h
	clang -O2 -g -Wall -target bpf -D__TARGET_ARCH_x86 -I$(EBPF_DIR) -c $< -o $@

$(EBPF_DIR)/server.skel.h: $(EBPF_DIR)/server.bpf.o
	bpftool gen skeleton $< > $@

clean:
	rm -f client peer_server translator local_receiver local_sender
	rm -f $(EBPF_DIR)/server.bpf.o $(EBPF_DIR)/server.skel.h
