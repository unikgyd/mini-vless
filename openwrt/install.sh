#!/bin/sh
# Idempotent installer for mini-vless on OpenWrt
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

ARCH=$(uname -m)
if [ -n "${EXPECTED_ARCH:-}" ] && [ "$ARCH" != "$EXPECTED_ARCH" ]; then
    echo "Error: expected $EXPECTED_ARCH router, detected '$ARCH'" >&2
    exit 1
fi

for cmd in nft ip; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "Warning: '$cmd' not found; install nftables / ip-full before starting" >&2
    fi
done

if [ ! -e /sys/module/nft_tproxy ] && [ "${MINI_VLESS_IGNORE_TPROXY_CHECK:-0}" != "1" ]; then
    echo "Note: kernel module nft_tproxy not currently loaded; if UDP TPROXY is needed, install kmod-nft-tproxy and kmod-nf-tproxy (or set udp_listen = \"\" in /etc/mini-vless/config.toml)." >&2
fi

if [ -x /etc/init.d/mini-vless ]; then
    /etc/init.d/mini-vless stop 2>/dev/null || true
fi

mkdir -p /usr/bin /etc/mini-vless /etc/init.d

cp -f "$SCRIPT_DIR/usr/bin/mini-vless" /usr/bin/mini-vless
cp -f "$SCRIPT_DIR/etc/mini-vless/update-cn.sh" /etc/mini-vless/update-cn.sh
cp -f "$SCRIPT_DIR/etc/mini-vless/nft-rules.sh" /etc/mini-vless/nft-rules.sh
cp -f "$SCRIPT_DIR/etc/init.d/mini-vless" /etc/init.d/mini-vless

chmod +x /usr/bin/mini-vless /etc/mini-vless/update-cn.sh /etc/mini-vless/nft-rules.sh /etc/init.d/mini-vless

if [ ! -f /etc/mini-vless/config.toml ]; then
    cp -f "$SCRIPT_DIR/etc/mini-vless/config.toml" /etc/mini-vless/config.toml
else
    if grep -q '^[[:space:]]*listen[[:space:]]*=[[:space:]]*"127\.0\.0\.1:' /etc/mini-vless/config.toml; then
        sed -i 's/^\([[:space:]]*listen[[:space:]]*=[[:space:]]*"\)127\.0\.0\.1:/\10.0.0.0:/' /etc/mini-vless/config.toml
        echo "Migrated listen address in /etc/mini-vless/config.toml to 0.0.0.0 for LAN TCP redirect"
    else
        echo "Preserving existing /etc/mini-vless/config.toml"
    fi
fi

if [ ! -f /etc/mini-vless/cn4.nft ] && [ -f "$SCRIPT_DIR/etc/mini-vless/cn4.nft" ]; then
    cp -f "$SCRIPT_DIR/etc/mini-vless/cn4.nft" /etc/mini-vless/cn4.nft
fi

CRON_FILE="/etc/crontabs/root"
CRON_JOB="15 4 */3 * * /etc/mini-vless/update-cn.sh --reload"
mkdir -p /etc/crontabs
touch "$CRON_FILE"
if ! grep -Fqx "$CRON_JOB" "$CRON_FILE"; then
    grep -Fv '/etc/mini-vless/update-cn.sh' "$CRON_FILE" > "${CRON_FILE}.tmp" || true
    echo "$CRON_JOB" >> "${CRON_FILE}.tmp"
    mv -f "${CRON_FILE}.tmp" "$CRON_FILE"
fi
if [ -x /etc/init.d/cron ]; then
    /etc/init.d/cron enable 2>/dev/null || true
    /etc/init.d/cron restart 2>/dev/null || true
fi
echo "Scheduled CN IP list auto-update cron: $CRON_JOB"

/usr/bin/mini-vless --version

if [ -n "${1:-}" ]; then
    /etc/init.d/mini-vless import "$1"
else
    echo "Installed cleanly. Next step:"
    echo "  /etc/init.d/mini-vless import /tmp/uri.txt   # or import 'vless://...'"
fi
