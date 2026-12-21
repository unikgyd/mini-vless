# mini-vless Deployment Guide (OpenWrt aarch64 / Xiaomi AX3000T RD03v2)

## Target Hardware & ABI
- Tested device: Xiaomi AX3000T RD03v2 (`xiaomi,mi-router-ax3000t-v2`, `qualcommax/ipq50xx`, `aarch64_cortex-a53`)
- Binary: `usr/bin/mini-vless` (`aarch64-unknown-linux-musl`, static-pie linked, stripped)
- Protocols: `VLESS + REALITY (X25519MLKEM768 + Chrome 140 + optional pqv ML-DSA-65) + xtls-rprx-vision + optional mlkem768x25519plus (0-RTT/1-RTT) + UDP TPROXY (XUDP)`

## Prerequisites on OpenWrt
- Required for TCP transparent proxy: `nftables` (built into OpenWrt 23.05+/25.12 `fw4`).
- Required if UDP TPROXY (`udp_listen = "0.0.0.0:10801"`) is enabled:
  - `kmod-nft-tproxy`, `kmod-nf-tproxy`, and `ip-full` (or `ip` with `ip rule` support).
  - If your firmware lacks `kmod-nft-tproxy`, set `udp_listen = ""` in `/etc/mini-vless/config.toml` (TCP transparent proxy still works and non-CN STUN UDP `3478/5349/19302` is dropped).
- Optional for one-click split DNS: `chinadns-ng` and `/usr/share/passwall/rules/{chnlist,gfwlist}`.
  - When present (and `MINI_VLESS_NO_DNS!=1`), `/etc/init.d/mini-vless` automatically runs `chinadns-ng` on `127.0.0.1:5353`, redirects LAN `:53` DNS queries to the router, filters overseas `AAAA` records, switches `dnsmasq` on `start`, and restores `dnsmasq` cleanly on `stop`.

## 1. Upload & Install
```sh
scp -O mini-vless-0.1.0-rd03v2-aarch64-musl.tar.gz root@192.168.1.1:/tmp/
ssh root@192.168.1.1
cd /tmp && tar xzf mini-vless-0.1.0-rd03v2-aarch64-musl.tar.gz
cd mini-vless-rd03v2
sha256sum -c SHA256SUMS
sh ./install.sh
```
`./install.sh` preserves any existing `/etc/mini-vless/config.toml` and schedules an automatic CN IPv4 CIDR update cron job (`15 4 */3 * * /etc/mini-vless/update-cn.sh --reload`).

## 2. Import `vless://` URIs, Switch & Health Check
For URIs >4 KB (e.g. `mlkem768x25519plus` + `pqv`), write to a file or use stdin `-` so the SSH TTY 4096-byte line limit does not truncate the URI. Multiple URIs (newline-separated or Base64 subscription) are supported in one import:
```sh
cat > /tmp/uri.txt <<'EOF'
vless://...#Node-A
vless://...#Node-B
EOF
/etc/init.d/mini-vless import /tmp/uri.txt            # append/merge (default)
/etc/init.d/mini-vless import /tmp/uri.txt --use      # append and switch to first imported
/etc/init.d/mini-vless import /tmp/uri.txt --replace  # overwrite entire node pool
rm -f /tmp/uri.txt

/etc/init.d/mini-vless list                           # list nodes (* = active)
/etc/init.d/mini-vless use 2                          # switch by index or name & restart
/etc/init.d/mini-vless remove 2                       # remove node
/etc/init.d/mini-vless check                          # probe active node
/etc/init.d/mini-vless check all                      # probe all nodes concurrently
```
This keeps `/etc/mini-vless/nodes.toml` and syncs the active node to `/etc/mini-vless/config.toml`, enables `/etc/rc.d/S99mini-vless` autostart, loads `table ip mini_vless` (including Tailscale UDP `41641` P2P bypass) + policy routing (`fwmark 1 -> table 100`), and starts `procd` respawn daemons.

*(If `sni=` was omitted in the URI and the server requires a specific SNI domain, update `sni = "..."` in `/etc/mini-vless/config.toml` and run `/etc/init.d/mini-vless restart`.)*

## 3. One-Click Toggle & Maintenance
```sh
/etc/init.d/mini-vless stop                 # Stop proxy & chinadns-ng and restore direct DNS
/etc/init.d/mini-vless start                # Start proxy & split DNS
/etc/mini-vless/update-cn.sh --reload       # Manually update @cn4 and hot-reload nftables
```

## 4. Verify Deployment
```sh
ps w | grep -E '[m]ini-vless|[c]hinadns-ng'
grep -E 'VmRSS|VmHWM|Threads' /proc/$(pidof mini-vless)/status
nft list table ip mini_vless | grep -E 'chain |tproxy|redirect|41641'
cat /etc/crontabs/root
logread -e mini-vless
```
From a LAN client whose gateway is the router, verify `curl -4 https://1.0.0.1/cdn-cgi/trace` and `curl -I https://www.google.com/`.
