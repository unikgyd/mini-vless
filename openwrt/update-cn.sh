#!/bin/sh
# /etc/mini-vless/update-cn.sh
set -eu

RELOAD=0
if [ "${1:-}" = "--reload" ]; then
    RELOAD=1
fi

TMP_FILE="/tmp/cn4.txt"
PERSIST_TMP="/etc/mini-vless/cn4.nft.tmp"
PERSIST_FILE="/etc/mini-vless/cn4.nft"
TMP_NFT="/tmp/cn4.nft"

cleanup() {
    rm -f "$TMP_FILE" "$PERSIST_TMP"
}
trap cleanup EXIT INT TERM

log_msg() {
    if command -v logger >/dev/null 2>&1; then
        logger -t mini-vless "$1"
    fi
}

fetch_url() {
    url="$1"
    if command -v curl >/dev/null 2>&1; then
        curl -4 -fsSL --connect-timeout 10 --max-time 30 "$url" -o "$TMP_FILE" 2>/dev/null && return 0
    fi
    if command -v wget >/dev/null 2>&1; then
        wget -T 20 -qO "$TMP_FILE" "$url" 2>/dev/null && return 0
    fi
    return 1
}

if [ -n "${CN4_URL:-}" ]; then
    URLS="$CN4_URL"
else
    URLS="https://fastly.jsdelivr.net/gh/fernvenue/chn-cidr-list@master/ipv4.txt
https://ispip.clang.cn/all_cn.txt
https://raw.githubusercontent.com/fernvenue/chn-cidr-list/master/ipv4.txt"
fi

COUNT=0
USED_URL=""
for url in $URLS; do
    if fetch_url "$url"; then
        COUNT=$(grep -Ec '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/[0-9]+)?$' "$TMP_FILE" || echo 0)
        if [ "$COUNT" -ge 1000 ]; then
            USED_URL="$url"
            break
        fi
    fi
    rm -f "$TMP_FILE"
done

if [ -z "$USED_URL" ]; then
    log_msg "cn4 update failed: no mirror returned >= 1000 IPv4 CIDRs"
    echo "Error: failed to download valid CN IPv4 CIDR list" >&2
    exit 1
fi

mkdir -p /etc/mini-vless
{
    echo "define CN4_LIST = {"
    grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/[0-9]+)?$' "$TMP_FILE" | sed 's/$/,/'
    echo "}"
} > "$PERSIST_TMP"

mv -f "$PERSIST_TMP" "$PERSIST_FILE"
cp -f "$PERSIST_FILE" "$TMP_NFT"
log_msg "updated cn4.nft ($COUNT CIDRs from $USED_URL)"

if [ "$RELOAD" -eq 1 ] && nft list table ip mini_vless >/dev/null 2>&1; then
    if /etc/mini-vless/nft-rules.sh; then
        log_msg "reloaded nftables rules with updated cn4.nft"
    else
        log_msg "warning: failed to reload nftables rules after cn4 update"
        exit 1
    fi
fi
