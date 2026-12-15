#!/bin/zsh

SESSION="ksu"
DIR="/home/dima853/ksu"
BIN_DIR="$DIR/bin"
KEYS_DIR="$DIR/keys"
TCPDUMP_BIN="$(command -v tcpdump)"
PIDFILE="/tmp/ksu_sudo_keepalive.pid"
PROCS=(onion_node1 onion_node2 onion_node3 local_sender peer_server local_receiver client tcpdump)

start_sudo_keepalive() {
    sudo -v || exit 1
    if [[ -f "$PIDFILE" ]]; then
        kill "$(cat "$PIDFILE")" 2>/dev/null
        rm -f "$PIDFILE"
    fi
    (
        while true; do
            sleep 60
            sudo -n true 2>/dev/null || exit 0
        done
    ) &!
    echo $! > "$PIDFILE"
}

stop_sudo_keepalive() {
    if [[ -f "$PIDFILE" ]]; then
        kill "$(cat "$PIDFILE")" 2>/dev/null
        rm -f "$PIDFILE"
    fi
}

case "$1" in
    start)
        start_sudo_keepalive

        # 1. graceful stop
        for p in $PROCS; do pkill -TERM -x "$p" 2>/dev/null; done
        sleep 0.5
        for p in $PROCS; do pkill -KILL -x "$p" 2>/dev/null; done
        sudo ip -force link set dev lo xdp off 2>/dev/null

        # 2. capabilities (чтобы local_sender и tcpdump работали без sudo)
        sudo setcap cap_bpf,cap_sys_admin,cap_perfmon,cap_net_admin,cap_ipc_lock,cap_sys_resource+ep "$BIN_DIR/local_sender"
        sudo setcap cap_net_raw,cap_net_admin+eip "$TCPDUMP_BIN"

        # 3. чистая сессия
        tmux kill-session -t "$SESSION" 2>/dev/null
        tmux new-session -d -s "$SESSION" -c "$DIR"

        # 6 панелей
        tmux split-window -h -t "$SESSION:0.0" -c "$DIR"
        tmux split-window -h -t "$SESSION:0.1" -c "$DIR"
        tmux split-window -v -t "$SESSION:0.0" -c "$DIR"
        tmux split-window -v -t "$SESSION:0.1" -c "$DIR"
        tmux split-window -v -t "$SESSION:0.2" -c "$DIR"
        tmux select-layout -t "$SESSION:0" tiled

        # Ноды в фоне
        tmux send-keys -t "$SESSION:0.0" "nohup $BIN_DIR/onion_node1 > /tmp/node1.log 2>&1 &" Enter
        sleep 0.3
        tmux send-keys -t "$SESSION:0.0" "nohup $BIN_DIR/onion_node2 > /tmp/node2.log 2>&1 &" Enter
        sleep 0.3
        tmux send-keys -t "$SESSION:0.0" "nohup $BIN_DIR/onion_node3 > /tmp/node3.log 2>&1 &" Enter
        sleep 0.5

        # Панель 0: Проверка связности с Ubuntu translator
        tmux send-keys -t "$SESSION:0.0" "echo '=== Translator на Ubuntu 192.168.122.74:4443 ==='; ping -c 2 192.168.122.74" Enter
        sleep 0.5

        # Панель 1: Local Receiver
        tmux send-keys -t "$SESSION:0.1" "$BIN_DIR/local_receiver" Enter
        sleep 0.5

        # Панель 2: Local Sender (Node0)
        tmux send-keys -t "$SESSION:0.2" "$BIN_DIR/local_sender" Enter
        sleep 1.5

        # Панель 3: Peer Server
        tmux send-keys -t "$SESSION:0.3" "$BIN_DIR/peer_server" Enter
        sleep 0.5

        # Панель 4: Client
        tmux send-keys -t "$SESSION:0.4" "sleep 1 && $BIN_DIR/client" Enter
        sleep 0.5

        # Панель 5: tcpdump без sudo (благодаря setcap)
        tmux send-keys -t "$SESSION:0.5" "$TCPDUMP_BIN -i any -nn -A -s0 'udp port 4443 or udp port 5001 or udp port 5002 or udp port 5003 or udp port 40000 or udp port 40002 or udp port 40004'" Enter

        tmux attach-session -t "$SESSION"
        ;;
    stop)
        for p in $PROCS; do pkill -TERM -x "$p" 2>/dev/null; done
        sleep 0.3
        for p in $PROCS; do pkill -KILL -x "$p" 2>/dev/null; done
        sudo -n ip -force link set dev lo xdp off 2>/dev/null || sudo ip -force link set dev lo xdp off 2>/dev/null
        tmux kill-session -t "$SESSION" 2>/dev/null
        stop_sudo_keepalive
        ;;
    *) echo "Использование: $0 {start|stop}"; exit 1 ;;
esac
