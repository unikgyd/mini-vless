# mini-vless

[English](README.md) | **[简体中文](README_zh.md)**

> **Companion Server**: Pair natively with **[`mini-reality`](https://github.com/unikgyd/mini-reality)** — a high-performance pure-Rust VLESS + REALITY server built for cloud `x86_64` (GCP/AWS) and `aarch64` (Oracle ARM/Graviton) VPS instances.
>
> ```text
> 1. Deploy mini-reality on VPS  ──▶  mini-reality show-link -c /etc/mini-reality/config.toml
> 2. Import URI on OpenWrt       ──▶  /etc/init.d/mini-vless import /tmp/uri.txt
> 3. Verify end-to-end           ──▶  /etc/init.d/mini-vless check
> ```

An ultra-lightweight, pure-Rust transparent proxy client for OpenWrt routers (`128 MB / 256 MB` RAM class) supporting only **VLESS + REALITY (with Post-Quantum Cryptography) + `xtls-rprx-vision` + UDP TPROXY (XUDP)**, paired with kernel-level `nftables` geo-routing and one-click `chinadns-ng` split DNS.

No multi-protocol bloat, no Go runtime/GC pauses, no heavy in-process rule trees (`geoip.dat` / `geosite.dat`), and no Web UI overhead.

---

## Measured Footprint (Real Hardware)

Measured on a **Xiaomi AX3000T RD03v2** (`qualcommax/ipq50xx`, `aarch64_cortex-a53`, OpenWrt SNAPSHOT, ~170.7 MiB usable RAM) under active LAN usage (**33 active connections/sockets**):

| Component | Static Binary | Steady `VmRSS` | Heap (`RssAnon`) | Peak `VmHWM` | Threads |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`mini-vless`** | **1.2–1.6 MiB** (`aarch64` / `x86_64`) | **3.21 MiB** (`3288 kB`) | `2.19 MiB` | `5.89 MiB` | 3 |
| **`chinadns-ng`** *(optional split DNS)* | — | **3.15 MiB** (`3228 kB`) | `2.92 MiB` | `3.15 MiB` | 1 |
| **Total Gateway Footprint** | — | **6.36 MiB** | `5.11 MiB` | `9.04 MiB` | 4 |

For comparison, multi-protocol Go cores typically consume 30–100+ MiB RSS on the same routers.

---

## AI Agent Deployment Playbook

Follow these steps verbatim when deploying `mini-vless` to an OpenWrt router.

### Step A — Pre-flight Checks (on OpenWrt)

```sh
uname -m
cat /etc/openwrt_release
free -m
which nft dnsmasq chinadns-ng || true
uci get network.lan.device || echo "br-lan"
```

### Step B — Download & Verify Latest Release Asset

Map `uname -m` to the matching release asset from [`unikgyd/mini-vless` Releases](https://github.com/unikgyd/mini-vless/releases/latest):

| `uname -m` | Release Asset Suffix | Typical Devices |
| :--- | :--- | :--- |
| `aarch64` | `aarch64-musl.tar.gz` | Xiaomi AX3000T, Redmi AX6000, Qihoo 360T7, RPi 4/5 |
| `x86_64` | `x86_64-musl.tar.gz` | x86_64 soft routers / VMs |
| `armv7l` (hard-float) | `armv7hf-musl.tar.gz` | ARMv7hf routers |
| `armv7l` (soft-float) | `armv7sf-musl.tar.gz` | ARMv7sf routers |
| `riscv64` | `riscv64-musl.tar.gz` | RISC-V boards |

On your workstation (with internet access), download, verify, and upload to OpenWrt using `scp -O` (required for Dropbear):

```sh
ARCH="aarch64"   # Set from Step A: aarch64 | x86_64 | armv7hf | armv7sf | riscv64
ROUTER="root@192.168.1.1"

TAG=$(curl -fsSL https://api.github.com/repos/unikgyd/mini-vless/releases/latest \
  | grep -m1 '"tag_name"' | cut -d'"' -f4)
TAR="mini-vless-${TAG}-${ARCH}-musl.tar.gz"
URL="https://github.com/unikgyd/mini-vless/releases/download/${TAG}/${TAR}"

curl -fsSL -o "/tmp/${TAR}" "$URL"
curl -fsSL -o "/tmp/SHA256SUMS.txt" \
  "https://github.com/unikgyd/mini-vless/releases/download/${TAG}/SHA256SUMS.txt"
(cd /tmp && grep " ${TAR}$" SHA256SUMS.txt | sha256sum -c -)

scp -O "/tmp/${TAR}" "${ROUTER}:/tmp/${TAR}"
rm -f "/tmp/${TAR}" "/tmp/SHA256SUMS.txt"
```

### Step C — Non-Interactive Install & URI Import (on OpenWrt)

```sh
cd /tmp
TAR=$(ls -1 mini-vless-v*-musl.tar.gz | head -n 1)
tar -xzf "$TAR"
DIR="${TAR%-musl.tar.gz}"
sh "/tmp/${DIR}/install.sh"
rm -rf "/tmp/${TAR}" "/tmp/${DIR}"
```

Obtain the `vless://` link (e.g., from companion server [`mini-reality`](https://github.com/unikgyd/mini-reality): `mini-reality show-link -c /etc/mini-reality/config.toml`), write it to `/tmp/uri.txt` (one or more URIs per file, or Base64 subscription text), import, and delete the temp file:

```sh
cat > /tmp/uri.txt <<'EOF'
vless://...
EOF

# Merge/append into /etc/mini-vless/nodes.toml (or add --replace to overwrite, --use to activate)
/etc/init.d/mini-vless import /tmp/uri.txt --use
rm -f /tmp/uri.txt
```

### Step D — Verification Checklist (on OpenWrt)

```sh
# 1. End-to-end REALITY + PQ + VLESS + Vision probe (expects OK, http=200, exit=<VPS_IP>)
/etc/init.d/mini-vless check

# 2. Verify nftables rules (@cn4 bypass, redirect :10800, tproxy :10801, Tailscale UDP 41641 return)
nft list table ip mini_vless | head -n 45

# 3. Verify service status and RAM footprint
/etc/init.d/mini-vless status
grep -E '^(VmRSS|RssAnon|VmHWM|Threads):' /proc/$(pidof mini-vless)/status
```

Optional test from a **LAN client** (not from the router shell itself):
```sh
curl -fsS http://1.0.0.1/cdn-cgi/trace -H "Host: cp.cloudflare.com"
```

### Step E — Guardrails / Pitfalls for AI Agents

- **NEVER pass >4 KB post-quantum URIs (`mlkem768x25519plus` + `pqv`) as raw SSH CLI arguments** — TTY line buffers truncate at 4096 bytes. Always write to `/tmp/uri.txt` or pipe via stdin `-`, then `rm -f /tmp/uri.txt`.
- **NEVER add router-local `output` redirect rules** — `mini-vless` proxies LAN client traffic only (plus narrow `output_dns` for `{1.1.1.1, 8.8.8.8} tcp/53` when split DNS is active). Verify from the router shell with `/etc/init.d/mini-vless check`, not `curl ip.sb`.
- **Always use `scp -O`** when uploading to OpenWrt Dropbear SSH.
- **Keep `listen = "0.0.0.0:10800"`** (never `127.0.0.1:10800` for LAN transparent redirect). `install.sh` preserves existing `/etc/mini-vless/config.toml` and migrates legacy `127.0.0.1:`.
- **One-click rollback**: `/etc/init.d/mini-vless stop` disables transparent proxy and cleanly restores direct `dnsmasq` DNS.
- **Never commit or leak real `vless://` URIs, UUIDs, or private keys** in logs or repositories.

---

## Architecture

```text
[LAN Device]
     │
     ├─ TCP/UDP :53 ──▶ nftables redirect :53 ─▶ dnsmasq ─▶ chinadns-ng (127.0.0.1:5353)
     │                                                          ├─ CN domains  ──▶ Direct WAN DNS
     │                                                          └─ GFW domains ──▶ tcp://1.1.1.1 (via mini-vless, AAAA filtered)
     │
     ├─ LAN / Reserved / @cn4 / Tailscale UDP 41641 ──▶ Direct WAN (nftables return)
     │
     └─ Foreign TCP & UDP ──▶ nftables redirect :10800 / tproxy :10801
                                  │
                                  ▼
                            [mini-vless (Rust)]
                              1. SO_ORIGINAL_DST / IP_RECVORIGDSTADDR
                              2. REALITY (multi-fp + X25519MLKEM768 + optional pqv ML-DSA-65)
                              3. Optional VLESS PQ Encryption (mlkem768x25519plus, 0-RTT/1-RTT)
                              4. VLESS + xtls-rprx-vision (direct-copy TLS 1.3 splice) / XUDP
```

---

## Supported Protocols & Features

- **VLESS + REALITY (TLS 1.3)**:
  - Multi-fingerprint ClientHello (`fp`): **`chrome`**, **`chrome140`**, **`edge`**, **`firefox`** (Firefox 135+ with `X25519MLKEM768`), **`safari`** / **`ios`** (Safari 18, `X25519`), and **`random`** / **`randomized`** per-connection rotation.
  - Pre-expanded hardware-accelerated AEAD keys with in-place `encrypt_in_place_detached` / `decrypt_in_place_detached`.
  - TLS 1.3 `KeyUpdate` post-handshake traffic key rotation.
  - Optional REALITY **`pqv` (`ML-DSA-65`)** certificate extension verification (`fips204`).
- **VLESS Post-Quantum Encryption (`mlkem768x25519plus`)**:
  - Modes: `native`, `xorpub`, `random`.
  - Handshake: `0rtt` (with ticket cache & automatic invalidation fallback) and `1rtt`.
  - Keys: single `X25519` (32B), single `ML-KEM-768` (1184B), or chained multi-key layers, plus custom padding specs.
- **`xtls-rprx-vision` & `xtls-rprx-vision-udp443`**: Zero-copy direct splice once inner TLS 1.3 handshake records complete.
- **Full TCP + UDP Transparent Proxy**:
  - TCP via `nftables redirect` (`SO_ORIGINAL_DST`).
  - UDP via `nftables tproxy` (`IP_TRANSPARENT`, `IP_RECVORIGDSTADDR`, `SO_REUSEPORT` reply sockets) + **XUDP** multiplexing.
  - Graceful TCP-only fallback when `kmod-nft-tproxy` / `ip-full` is absent (dropping non-CN STUN ports `3478/5349/19302`).
- **Multi-Node Management & Live Health Check**:
  - Batch import from URI, file, or stdin `-` (newline-separated or Base64 subscription), append/merge or `--replace`.
  - `check [index|name|all]` probes through the full REALITY + PQ + VLESS + Vision stack against `1.0.0.1:80` (`Host: cp.cloudflare.com`), printing handshake RTT, total RTT, HTTP `200`, `exit=` IP, `loc=`, and `colo=`.
  - Auto-infers `security=reality` when `security=` is omitted and `pbk=` is present.
- **One-Click OpenWrt Service & Router Quality-of-Life**:
  - `/etc/init.d/mini-vless start | stop | restart` (and LuCI *System -> Startup*) manages both `mini-vless` and `chinadns-ng` and switches/restores `dnsmasq`.
  - Hijacks LAN `:53` DNS queries when split DNS is active (handles devices with hardcoded static DNS like `223.5.5.5` or `1.1.1.1`).
  - Bypasses **Tailscale** `UDP 41641` (`sport`/`dport`) so STUN & WireGuard P2P hole-punching keep your real WAN IPv4 without leaking browser WebRTC (`3478`).
  - `install.sh` installs a 3-day cron job (`15 4 */3 * *`) to update `@cn4` from multi-mirror CIDR lists and hot-reload `nftables` only when running.

---

## Build From Source

Requires Rust (`rustup target add aarch64-unknown-linux-musl` or `x86_64-unknown-linux-musl`):

```sh
# Cross-compile for aarch64 OpenWrt (e.g., Xiaomi AX3000T, Redmi AX6000, 360T7)
RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=yes -C linker=rust-lld" \
  cargo build --release --target aarch64-unknown-linux-musl

# Or static musl build on x86_64
RUSTFLAGS="-C target-feature=+crt-static" \
  cargo build --release --target x86_64-unknown-linux-musl
```

---

## Configuration & CLI Reference

### `/etc/mini-vless/config.toml`

```toml
listen = "0.0.0.0:10800"
udp_listen = "0.0.0.0:10801"     # Set "" to disable UDP TPROXY
workers = 0                      # 0 = match CPU cores; set e.g. 2 to cap threads/RAM
server = "your.server.ip"
port = 443
uuid = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
sni = "www.example.com"
public_key = "Base64UrlPubKey"
short_id = "0123456789abcdef"    # Optional ("" if unused)
encryption = "none"              # "none" or "mlkem768x25519plus.<native|xorpub|random>.<0rtt|1rtt>..."
fingerprint = "chrome140"        # chrome|chrome140|edge|firefox|safari|ios|random|randomized
flow = "xtls-rprx-vision"        # "xtls-rprx-vision", "xtls-rprx-vision-udp443", or ""
mldsa65_verify = ""              # Optional REALITY pqv ML-DSA-65 public key
```

### CLI Usage

```text
mini-vless [-c <config.toml>]
mini-vless import <vless://...|file|-> [--replace|-r|--overwrite] [--use|-u] [--name <name>] [--nodes <nodes.toml>] [-c <config.toml>]
mini-vless list [--nodes <nodes.toml>] [-c <config.toml>]
mini-vless use <index|name> [--nodes <nodes.toml>] [-c <config.toml>]
mini-vless remove <index|name> [--nodes <nodes.toml>] [-c <config.toml>]
mini-vless check [index|name|all] [--all|-a] [--timeout <secs>] [--target <ip:port>] [--nodes <nodes.toml>] [-c <config.toml>]
mini-vless --from-uri <vless://...|file|-> [-o <config.toml|->] [--listen <addr:port>] [--udp-listen <addr:port>] [--workers <n>]
mini-vless [-h] [-v]
```

### Environment Variables & Maintenance

- `MINI_VLESS_WORKERS=2` — Override Tokio worker thread count at runtime.
- `MINI_VLESS_NO_DNS=1` — Skip automatic `chinadns-ng` / `dnsmasq` split-DNS linkage in `/etc/init.d/mini-vless`.
- `MINI_VLESS_NO_NFT=1` — Skip loading `nftables` rules (e.g., standalone testing).
- `LAN_IFACE=br-lan` — Override LAN bridge interface guarded in `nft-rules.sh` (defaults to UCI `network.lan.device`).
- Manual CN CIDR update: `/etc/mini-vless/update-cn.sh --reload`

For detailed hardware notes and troubleshooting, see [openwrt/DEPLOY.md](openwrt/DEPLOY.md).

---

## License

[MIT](LICENSE) — provided for legitimate network research and personal router optimization. Users are responsible for complying with local laws and regulations.
