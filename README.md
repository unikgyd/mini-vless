# mini-vless

[English](README.md) | **[简体中文](README_zh.md)**

An ultra-lightweight, pure-Rust transparent proxy client for OpenWrt routers (`128 MB / 256 MB` RAM class) supporting only **VLESS + REALITY (with Post-Quantum Cryptography) + `xtls-rprx-vision` + UDP TPROXY (XUDP)**, paired with kernel-level `nftables` geo-routing and one-click `chinadns-ng` split DNS.

No multi-protocol bloat, no Go runtime/GC pauses, no heavy in-process rule trees (`geoip.dat` / `geosite.dat`), and no Web UI overhead.

---

## Measured Footprint (Real Hardware)

Measured on a **Xiaomi AX3000T RD03v2** (`qualcommax/ipq50xx`, `aarch64_cortex-a53`, OpenWrt SNAPSHOT, ~170.7 MiB usable RAM) under active LAN usage (**33 active connections/sockets**):

| Component | Static Binary | Steady `VmRSS` | Heap (`RssAnon`) | Peak `VmHWM` | Threads |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`mini-vless`** | **1.2 MiB** (`aarch64`) / **1.4 MiB** (`x86_64`) | **3.21 MiB** (`3288 kB`) | `2.19 MiB` | `5.89 MiB` | 3 |
| **`chinadns-ng`** *(optional split DNS)* | — | **3.15 MiB** (`3228 kB`) | `2.92 MiB` | `3.15 MiB` | 1 |
| **Total Gateway Footprint** | — | **6.36 MiB** | `5.11 MiB` | `9.04 MiB` | 4 |

For comparison, multi-protocol Go cores typically consume 30–100+ MiB RSS on the same routers.

---

## Purpose & Design Philosophy

Low-RAM OpenWrt routers (such as Xiaomi AX3000T, Qihoo 360T7, Redmi AX6000) suffer when running full-featured Go proxy cores plus user-space rule engines. `mini-vless` strips away legacy protocols (VMess, Trojan, Shadowsocks, WebSocket, gRPC, HTTPUpgrade) and delegates Mainland China IPv4 splitting to the Linux kernel via `nftables` (`@cn4`).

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
                              2. REALITY (Chrome 140 + X25519MLKEM768 + optional pqv ML-DSA-65)
                              3. Optional VLESS PQ Encryption (mlkem768x25519plus, 0-RTT/1-RTT)
                              4. VLESS + xtls-rprx-vision (direct-copy TLS 1.3 splice) / XUDP
```

---

## Supported Protocols & Features

- **VLESS + REALITY (TLS 1.3)**:
  - Chrome 140 ClientHello fingerprint with **GREASE**, shuffled extensions, `ALPS (0x44cd)`, `compress_certificate`, GREASE ECH, and hybrid post-quantum **`X25519MLKEM768` (`0x11EC`)** + `X25519` key share.
  - Optional REALITY **`pqv` (`ML-DSA-65`)** certificate extension verification (`fips204`).
- **VLESS Post-Quantum Encryption (`mlkem768x25519plus`)**:
  - Modes: `native`, `xorpub`, `random`.
  - Handshake: `0rtt` (with ticket cache & automatic invalidation fallback) and `1rtt`.
  - Keys: single `X25519` (32B), single `ML-KEM-768` (1184B), or chained multi-key layers, plus custom padding specs.
- **`xtls-rprx-vision`**: Zero-copy direct splice once inner TLS 1.3 handshake records complete.
- **Full TCP + UDP Transparent Proxy**:
  - TCP via `nftables redirect` (`SO_ORIGINAL_DST`).
  - UDP via `nftables tproxy` (`IP_TRANSPARENT`, `IP_RECVORIGDSTADDR`, `SO_REUSEPORT` reply sockets) + **XUDP** (`StatusNew`/`StatusKeep`/`KeepAlive`) multiplexing.
  - Graceful TCP-only fallback when `kmod-nft-tproxy` / `ip-full` is absent (dropping non-CN STUN ports `3478/5349/19302`).
- **`vless://` URI Import**:
  - Imports directly from CLI arg, file, or stdin `-` (avoids SSH 4096-byte TTY line truncation on >4 KB post-quantum URIs).
  - Auto-infers `security=reality` when `security=` is omitted and `pbk=` is present.
- **One-Click OpenWrt Service Toggle & Router Quality-of-Life**:
  - `/etc/init.d/mini-vless start | stop | restart` (and LuCI *System -> Startup*) manages both `mini-vless` and `chinadns-ng` under a single `procd` service and automatically switches/restores `dnsmasq`.
  - Automatically hijacks LAN `:53` DNS queries when split DNS is active (handles devices with hardcoded static DNS like `223.5.5.5` or `1.1.1.1`).
  - Bypasses **Tailscale** `UDP 41641` (`sport`/`dport`) so STUN & WireGuard P2P hole-punching keep using your real WAN IPv4 without leaking browser WebRTC (`3478`).
  - `install.sh` automatically configures a 3-day cron job (`15 4 */3 * *`) to update `@cn4` from multi-mirror CIDR lists and hot-reload `nftables` only if the service is running.

---

## Quick Start (OpenWrt)

### Prebuilt Releases (Recommended)

Tagged releases (`v*`) automatically publish static musl OpenWrt bundles with `.github/workflows/release.yml` on [GitHub Releases](https://github.com/unikgyd/mini-vless/releases) for:
- `aarch64` (`aarch64-unknown-linux-musl` — Xiaomi AX3000T, Redmi AX6000, Qihoo 360T7, RPi 4/5, etc.)
- `x86_64` (`x86_64-unknown-linux-musl` — x86_64 soft routers / VMs)
- `armv7hf` (`armv7-unknown-linux-musleabihf`) & `armv7sf` (`armv7-unknown-linux-musleabi`)
- `riscv64` (`riscv64gc-unknown-linux-musl`)

Download the matching `mini-vless-v*-<arch>-musl.tar.gz`, upload to `/tmp/` on OpenWrt (`scp -O`), extract, and run `sh ./install.sh`.

### 1. Build Static Binary (From Source)

Requires Rust (`rustup target add aarch64-unknown-linux-musl` for ARM64 routers, or `x86_64-unknown-linux-musl` for x86_64):

```sh
# Cross-compile for aarch64 OpenWrt (e.g., Xiaomi AX3000T, Redmi AX6000, 360T7)
RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=yes -C linker=rust-lld" \
  cargo build --release --target aarch64-unknown-linux-musl

# Or native static musl build on x86_64
RUSTFLAGS="-C target-feature=+crt-static" \
  cargo build --release --target x86_64-unknown-linux-musl
```

### 2. Package & Install on Router

Copy `target/<triple>/release/mini-vless` to `openwrt/usr/bin/mini-vless` inside a bundle (matching the layout in `openwrt/`) and upload it to `/tmp/` on OpenWrt (`scp -O` for Dropbear):

```sh
sh ./install.sh
```

`install.sh` installs the binary & scripts, preserves existing `/etc/mini-vless/config.toml`, migrates legacy `127.0.0.1:` listen addresses to `0.0.0.0:`, and installs the every-3-days CN IP update cron job (`15 4 */3 * * /etc/mini-vless/update-cn.sh --reload`).

### 3. Multi-Node Import, Switch & Health Check

For >4 KB post-quantum URIs (`mlkem768x25519plus` + `pqv`), write to a file or pipe via stdin `-` so the terminal does not truncate the line. One file may contain **multiple `vless://` URIs** (newline-separated or Base64 subscription text):

```sh
cat > /tmp/uri.txt <<'EOF'
vless://...#Node-HK
vless://...#Node-SG
EOF

# Append/merge nodes into /etc/mini-vless/nodes.toml (keeps existing nodes)
/etc/init.d/mini-vless import /tmp/uri.txt

# Append and immediately switch active node to the first newly imported URI
/etc/init.d/mini-vless import /tmp/uri.txt --use

# Replace (overwrite) the entire node pool
/etc/init.d/mini-vless import /tmp/uri.txt --replace
rm -f /tmp/uri.txt

# Manage & probe nodes
/etc/init.d/mini-vless list              # List nodes (* = active)
/etc/init.d/mini-vless use 2             # Switch by index or name and restart
/etc/init.d/mini-vless remove 2          # Remove node from pool
/etc/init.d/mini-vless check             # Probe active node (handshake, RTT, exit IP/loc/colo)
/etc/init.d/mini-vless check all         # Probe all nodes concurrently
```

`import` syncs the active node to `/etc/mini-vless/config.toml` (keeping daemon memory zero-overhead), enables autostart, starts `mini-vless` (and `chinadns-ng` if installed), loads `nftables`, and switches `dnsmasq`. Existing single-node `/etc/mini-vless/config.toml` files are auto-seeded into `nodes.toml` on first use.

### 4. One-Click Toggle

```sh
/etc/init.d/mini-vless stop     # Disable proxy & restore direct router DNS cleanly
/etc/init.d/mini-vless start    # Re-enable transparent proxy & split DNS
/etc/init.d/mini-vless restart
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
fingerprint = "chrome140"        # "chrome140" or "chrome"
flow = "xtls-rprx-vision"        # "xtls-rprx-vision" or ""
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

### Useful Environment Variables & Maintenance

- `MINI_VLESS_WORKERS=2` — Override Tokio worker thread count at runtime.
- `MINI_VLESS_NO_DNS=1` — Skip automatic `chinadns-ng` / `dnsmasq` split-DNS linkage in `/etc/init.d/mini-vless`.
- `MINI_VLESS_NO_NFT=1` — Skip loading `nftables` rules (e.g., for standalone testing).
- `LAN_IFACE=br-lan` — Override LAN bridge interface guarded in `nft-rules.sh` (defaults to UCI `network.lan.device`).
- Manual CN CIDR update:
  ```sh
  /etc/mini-vless/update-cn.sh --reload
  ```

For detailed hardware notes and troubleshooting, see [openwrt/DEPLOY.md](openwrt/DEPLOY.md).

---

## License

[MIT](LICENSE) — provided for legitimate network research and personal router optimization. Users are responsible for complying with local laws and regulations.
