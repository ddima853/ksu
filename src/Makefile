# ═══════════════════════════════════════════════════════════════
#  KSU + KSX + eBPF — Makefile (корень ~/ksu)
# ═══════════════════════════════════════════════════════════════
CC      := gcc
CLANG   := clang
BPFTOOL := bpftool

KSU_DIR     := $(HOME)/ksu
EBPF_DIR    := $(HOME)/kryo-arch/ebpf-server
BUILD_DIR   := $(KSU_DIR)/build
BIN_DIR     := $(KSU_DIR)/bin

# ── Include ────────────────────────────────────────────────────
INC := -I$(KSU_DIR)/include/ksu \
       -I$(KSU_DIR)/include/ksx \
       -I$(KSU_DIR)/include \
       -I$(KSU_DIR)/vendor/monocypher/src \
       -I$(EBPF_DIR)

CFLAGS := -O2 -Wall -Wextra $(INC)

# ── Объекты библиотек ──────────────────────────────────────────
KSU_OBJS  := $(BUILD_DIR)/ksu_protocol.o $(BUILD_DIR)/ksu_handshake.o
KSX_OBJS  := $(BUILD_DIR)/ksx_cipher.o $(BUILD_DIR)/ksx_packet.o \
             $(BUILD_DIR)/ksx_superposition.o $(BUILD_DIR)/ksx_session.o
MONO_OBJS := $(BUILD_DIR)/monocypher.o
LIB_OBJS  := $(KSU_OBJS) $(KSX_OBJS) $(MONO_OBJS)

vpath %.c src/ksu src/ksx vendor/monocypher/src

# ── Директории ─────────────────────────────────────────────────
$(BUILD_DIR) $(BIN_DIR):
	@mkdir -p $@

# ── Правила объектов ───────────────────────────────────────────
$(BUILD_DIR)/%.o: %.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

# ── Простые приложения (без eBPF) ──────────────────────────────
SIMPLE_APPS := client peer_server onion_node1 onion_node2 onion_node3 \
               translator local_receiver gen_keys keygen

$(addprefix $(BIN_DIR)/,$(SIMPLE_APPS)): $(BIN_DIR)/%: src/apps/%.c $(LIB_OBJS) | $(BIN_DIR)
	$(CC) $(CFLAGS) $< $(LIB_OBJS) -o $@ -lm -lcrypto

# ── eBPF-скелет ────────────────────────────────────────────────
$(EBPF_DIR)/vmlinux.h:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@

$(EBPF_DIR)/server.bpf.o: $(EBPF_DIR)/server.bpf.c $(EBPF_DIR)/common.h $(EBPF_DIR)/vmlinux.h
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_x86 -I$(EBPF_DIR) -c $< -o $@

$(EBPF_DIR)/server.skel.h: $(EBPF_DIR)/server.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

# ── local_sender (с eBPF) ──────────────────────────────────────
$(BIN_DIR)/local_sender: src/apps/local_sender.c $(EBPF_DIR)/server.skel.h $(LIB_OBJS) | $(BIN_DIR)
	$(CC) $(CFLAGS) $< $(LIB_OBJS) -o $@ -lbpf -lelf -lz -lm

# ── Псевдо-цели ────────────────────────────────────────────────
.PHONY: all clean ebpf

ebpf: $(EBPF_DIR)/server.skel.h

all: $(addprefix $(BIN_DIR)/,$(SIMPLE_APPS)) $(BIN_DIR)/local_sender

clean:
	rm -rf $(BUILD_DIR) $(BIN_DIR)
	rm -f $(EBPF_DIR)/server.bpf.o $(EBPF_DIR)/server.skel.h