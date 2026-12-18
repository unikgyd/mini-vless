#!/bin/sh
# /etc/mini-vless/nft-rules.sh
set -eu

CONFIG_FILE="/etc/mini-vless/config.toml"

if [ -z "${PROXY_PORT:-}" ] && [ -f "$CONFIG_FILE" ]; then
    LISTEN_VAL=$(sed -n 's/^[[:space:]]*listen[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$CONFIG_FILE" | head -n 1)
    PROXY_PORT="${LISTEN_VAL##*:}"
fi
PROXY_PORT="${PROXY_PORT:-10800}"

if [ -z "${UDP_PORT:-}" ]; then
    if [ -f "$CONFIG_FILE" ] && grep -q '^[[:space:]]*udp_listen[[:space:]]*=' "$CONFIG_FILE"; then
        UDP_VAL=$(sed -n 's/^[[:space:]]*udp_listen[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$CONFIG_FILE" | head -n 1)
        if [ -n "$UDP_VAL" ]; then
            UDP_PORT="${UDP_VAL##*:}"
        else
            UDP_PORT=""
        fi
    else
        UDP_PORT="10801"
    fi
fi

SERVER_HOST="${1:-${SERVER_IP:-}}"
if [ -z "$SERVER_HOST" ] && [ -f "$CONFIG_FILE" ]; then
    SERVER_HOST=$(sed -n 's/^[[:space:]]*server[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$CONFIG_FILE" | head -n 1)
fi

if [ -z "$SERVER_HOST" ] || [ "$SERVER_HOST" = "your.server.ip" ]; then
    echo "Error: set SERVER_IP or configure server in $CONFIG_FILE" >&2
    exit 1
fi

if echo "$SERVER_HOST" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$'; then
    SERVER_IPS="$SERVER_HOST"
else
    SERVER_IPS=$(nslookup "$SERVER_HOST" 2>/dev/null | awk '
        /^Name:/ { in_ans = 1; next }
        in_ans && /^Address:/ {
            addr = $2
            if (addr !~ /:/ && !seen[addr]++) {
                out = (out ? out ", " addr : addr)
            }
        }
        END { print out }
    ')
    if [ -z "$SERVER_IPS" ]; then
        echo "Error: failed to resolve IPv4 address for server '$SERVER_HOST'" >&2
        exit 1
    fi
fi

if [ -z "${LAN_IFACE:-}" ]; then
    LAN_IFACE=$(uci -q get network.lan.device 2>/dev/null || echo "br-lan")
fi
LAN_GUARD=""
TCP_INPUT_RULE="tcp dport $PROXY_PORT accept"
if [ -n "$LAN_IFACE" ] && [ "$LAN_IFACE" != "all" ]; then
    LAN_GUARD="iifname != \"$LAN_IFACE\" return"
    TCP_INPUT_RULE="iifname \"$LAN_IFACE\" tcp dport $PROXY_PORT accept"
fi

modprobe nft_fib_ipv4 2>/dev/null || true
FIB_BYPASS=""
if [ -d /sys/module/nft_fib_ipv4 ]; then
    FIB_BYPASS="fib daddr type { local, broadcast, multicast } return"
fi

if [ -f /tmp/cn4.nft ]; then
    CN4_INCLUDE="/tmp/cn4.nft"
elif [ -f /etc/mini-vless/cn4.nft ]; then
    CN4_INCLUDE="/etc/mini-vless/cn4.nft"
else
    /etc/mini-vless/update-cn.sh
    CN4_INCLUDE="/etc/mini-vless/cn4.nft"
fi

nft delete table ip mini_vless 2>/dev/null || true
ip rule del fwmark 1 table 100 2>/dev/null || true
ip route del local 0.0.0.0/0 dev lo table 100 2>/dev/null || true

ENABLE_UDP_TPROXY=0
if [ -n "$UDP_PORT" ]; then
    modprobe nft_tproxy 2>/dev/null || true
    if [ -d /sys/module/nft_tproxy ] && ip rule add fwmark 1 table 100 2>/dev/null && ip route add local 0.0.0.0/0 dev lo table 100 2>/dev/null; then
        ENABLE_UDP_TPROXY=1
    else
        ip rule del fwmark 1 table 100 2>/dev/null || true
        ip route del local 0.0.0.0/0 dev lo table 100 2>/dev/null || true
        echo "Warning: UDP TPROXY unavailable (missing kmod-nft-tproxy or ip-full); falling back to TCP-only + STUN drop" >&2
    fi
fi

if [ -z "${HIJACK_DNS:-}" ]; then
    if uci -q get dhcp.@dnsmasq[0].server 2>/dev/null | grep -q '127\.0\.0\.1#5353'; then
        HIJACK_DNS=1
    else
        HIJACK_DNS=0
    fi
fi
DNS_HIJACK_NAT=""
DNS_HIJACK_TPROXY_SKIP=""
if [ "$HIJACK_DNS" = "1" ]; then
    DNS_HIJACK_NAT="meta l4proto { tcp, udp } th dport 53 redirect to :53"
    DNS_HIJACK_TPROXY_SKIP="udp dport 53 return"
fi

if [ "$ENABLE_UDP_TPROXY" -eq 1 ]; then
    UDP_TPROXY_BLOCK="
    chain tproxy_prerouting {
        type filter hook prerouting priority mangle; policy accept;

        $LAN_GUARD
        $FIB_BYPASS
        $DNS_HIJACK_TPROXY_SKIP
        # 放行 Tailscale 默认 WireGuard 端口 (41641)，避免代理干扰 STUN/P2P 打洞
        udp sport 41641 return
        udp dport 41641 return
        ip daddr { $SERVER_IPS } return
        ip daddr {
            0.0.0.0/8,
            10.0.0.0/8,
            100.64.0.0/10,
            127.0.0.0/8,
            169.254.0.0/16,
            172.16.0.0/12,
            192.168.0.0/16,
            224.0.0.0/4,
            240.0.0.0/4
        } return
        ip daddr @cn4 return

        meta l4proto udp meta mark set 1 tproxy to :$UDP_PORT accept
    }

    chain input_allow {
        type filter hook input priority filter - 1; policy accept;
        iifname "lo" tcp dport $PROXY_PORT accept
        $TCP_INPUT_RULE
        meta mark 1 accept
    }
"
else
    UDP_TPROXY_BLOCK="
    chain input_allow {
        type filter hook input priority filter - 1; policy accept;
        iifname "lo" tcp dport $PROXY_PORT accept
        $TCP_INPUT_RULE
    }

    chain forward_block {
        type filter hook forward priority filter; policy accept;

        # 未启用 UDP TPROXY 时，阻断非 CN STUN/TURN 端口防 WebRTC 泄露
        ip daddr != @cn4 udp dport { 3478, 5349, 19302 } drop
    }
"
fi

nft -f - <<EOF
include "$CN4_INCLUDE"

table ip mini_vless {
    set cn4 {
        type ipv4_addr
        flags interval
        elements = \$CN4_LIST
    }

    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;

        # 仅接管来自 LAN 接口的流量，放行本机与广播地址
        $LAN_GUARD
        $FIB_BYPASS
        $DNS_HIJACK_NAT

        # 放行代理服务器本身，避免透明代理回环
        ip daddr { $SERVER_IPS } return

        # 放行本地与保留网段
        ip daddr {
            0.0.0.0/8,
            10.0.0.0/8,
            100.64.0.0/10,
            127.0.0.0/8,
            169.254.0.0/16,
            172.16.0.0/12,
            192.168.0.0/16,
            224.0.0.0/4,
            240.0.0.0/4
        } return

        # 放行中国大陆 IPv4 区间
        ip daddr @cn4 return

        # 其余 TCP 流量重定向到 mini-vless
        meta l4proto tcp redirect to :$PROXY_PORT
    }

    chain output_dns {
        type nat hook output priority -100; policy accept;
        ip daddr { $SERVER_IPS } return
        ip daddr { 1.1.1.1, 8.8.8.8 } tcp dport 53 redirect to :$PROXY_PORT
    }
$UDP_TPROXY_BLOCK
}
EOF
