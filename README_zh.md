# mini-vless

**[English](README.md)** | 简体中文

专为 **128 MB / 256 MB 内存 OpenWrt 路由器** 打造的纯 Rust 极简透明代理客户端：砍掉一切历史包袱与多协议臃肿代码，只做 **VLESS + REALITY（含全套后量子密码）+ `xtls-rprx-vision` + UDP TPROXY（XUDP）**，配合内核态 `nftables` 大陆 IP 分流与一键联动 `chinadns-ng` 防污染 DNS。

无 Go 运行时与 GC 停顿、无 `geoip.dat` / `geosite.dat` 规则树常驻开销、无多余 Web/面板服务。

---

## 实测极低内存表现

在 **小米 AX3000T RD03v2**（`qualcommax/ipq50xx`、`aarch64_cortex-a53`、可用内存约 170.7 MiB）真实上网环境、**33 个活跃连接 / Socket** 下的实测数据：

| 进程 | 静态二进制体积 | 常驻物理内存 (`VmRSS`) | 独占堆 (`RssAnon`) | 历史峰值 (`VmHWM`) | 线程数 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`mini-vless`** | **1.2 MiB** (`aarch64`) / **1.4 MiB** (`x86_64`) | **3.21 MiB** (`3288 kB`) | `2.19 MiB` | `5.89 MiB` | 3 |
| **`chinadns-ng`** *(可选分流 DNS)* | — | **3.15 MiB** (`3228 kB`) | `2.92 MiB` | `3.15 MiB` | 1 |
| **整套网关合计** | — | **6.36 MiB** | `5.11 MiB` | `9.04 MiB` | 4 |

相比动辄 30–100+ MiB 内存占用的多协议 Go 内核，整套连同防污染分流 DNS 仅占 **约 6.4 MiB**，128 MB 级硬路由也能长期稳定高并发运行。

---

## 用途与架构设计

在低内存硬路由上，多协议支持、内置 DNS/路由大规则库以及 Go 运行时往往吃光可用 RAM。`mini-vless` 采用“减法设计”——所有分流交给 Linux 内核 `nftables`，Rust 守护进程只负责高速转发与最新安全协议：

```text
[局域网终端]
     │
     ├─ TCP/UDP :53 ──▶ nftables 劫持 :53 ─▶ dnsmasq ─▶ chinadns-ng (127.0.0.1:5353)
     │                                                      ├─ 国内域名 ──▶ 直连运营商 DNS
     │                                                      └─ 国外域名 ──▶ tcp://1.1.1.1 (经 mini-vless，屏蔽 AAAA)
     │
     ├─ 局域网 / 保留网段 / @cn4 / Tailscale UDP 41641 ──▶ 电信/宽带直连 (nftables return)
     │
     └─ 海外 TCP & UDP ──▶ nftables redirect :10800 / tproxy :10801
                                  │
                                  ▼
                            [mini-vless (Rust)]
                              1. SO_ORIGINAL_DST / IP_RECVORIGDSTADDR 还原目标
                              2. REALITY (Chrome 140 + X25519MLKEM768 + 可选 pqv ML-DSA-65)
                              3. 可选 VLESS 后量子加密 (mlkem768x25519plus，0-RTT/1-RTT)
                              4. VLESS + xtls-rprx-vision (TLS 1.3 直通零额外拷贝) / XUDP
```

---

## 支持特性

- **VLESS + REALITY（TLS 1.3）**：
  - 对齐 **Chrome 140** 指纹：GREASE、随机扩展顺序、`ALPS (0x44cd)`、`compress_certificate`、GREASE ECH，默认携带 **`X25519MLKEM768` (`0x11EC`)** + `X25519` 混合后量子密钥交换。
  - 支持可选 REALITY **`pqv`（`ML-DSA-65`）** 证书后量子验签（`fips204`）。
- **VLESS 后量子加密（`mlkem768x25519plus`）**：
  - 支持 `native`、`xorpub`、`random` 三种模式。
  - 支持 `0rtt`（带 ticket 缓存与失效自动回退）与 `1rtt`。
  - 支持单 `X25519`（32B）、单 `ML-KEM-768`（1184B）或**多密钥串联加密**与自定义 padding 分布。
- **`xtls-rprx-vision`**：内层 TLS 1.3 握手完成后自动切换 direct-copy 零拷贝转发。
- **完整 TCP + UDP 透明代理**：
  - TCP 通过 `nftables redirect`（`SO_ORIGINAL_DST`）。
  - UDP 通过 `nftables tproxy`（`IP_TRANSPARENT`、`IP_RECVORIGDSTADDR`、`SO_REUSEPORT` 回包）+ **XUDP** 多路复用。
  - 若固件缺少 `kmod-nft-tproxy` / `ip-full`，自动降级为纯 TCP 模式并丢弃海外 STUN 端口（`3478/5349/19302`）防止 WebRTC 泄露。
- **一键 `vless://` 链接导入**：
  - 支持直接参数、文件导入或 stdin `-`（避免 >4 KB 后量子链接经 SSH 粘贴被 TTY 4096 字节截断）。
  - 链接省略 `security=reality` 但包含 `pbk=` 时自动识别为 REALITY。
- **OpenWrt 单开关无痕切换 & 路由器友好细节**：
  - `/etc/init.d/mini-vless start | stop | restart`（或 LuCI「系统 -> 启动项」）单服务同时管理 `mini-vless` 与 `chinadns-ng`，并自动切换/恢复 `dnsmasq`（停掉即完全还原为普通直连路由器）。
  - 开启分流 DNS 时自动劫持局域网所有 `:53` 明文 DNS 查询，终端写死 `223.5.5.5` 或 `1.1.1.1` 也不会被污染。
  - 默认放行 **Tailscale** `UDP 41641`（`sport`/`dport`），保证 STUN 与 WireGuard P2P 打洞走真实宽带出口，且不放行 `3478` 以免影响浏览器 WebRTC 隐私。
  - `install.sh` 自动安装 **每 3 天更新一次** 大陆 IPv4 表（`@cn4`）的定时任务（`15 4 */3 * *`），多镜像切换且校验条数 `>= 1000`，仅在代理开启时热重载规则。

---

## 快速上手

### 预编译 Release 下载（推荐）

打 `v*` 标签后由 GitHub Actions 自动编译并发布多架构静态 musl 安装包至 [GitHub Releases](https://github.com/unikgyd/mini-vless/releases)，当前涵盖：
- `aarch64`（`aarch64-unknown-linux-musl` — 小米 AX3000T、红米 AX6000、奇虎 360T7、树莓派 4/5 等）
- `x86_64`（`x86_64-unknown-linux-musl` — x86_64 软路由 / 虚拟机）
- `armv7hf`（`armv7-unknown-linux-musleabihf`）与 `armv7sf`（`armv7-unknown-linux-musleabi`）
- `riscv64`（`riscv64gc-unknown-linux-musl`）

下载对应架构的 `mini-vless-v*-<arch>-musl.tar.gz`，上传至路由器 `/tmp/`（Dropbear 用 `scp -O`）解压后执行 `sh ./install.sh` 即可。

### 1. 从源码编译静态二进制

需安装 Rust（ARM64 路由器添加 `aarch64-unknown-linux-musl`，x86_64 路由器添加 `x86_64-unknown-linux-musl`）：

```sh
# 交叉编译 aarch64 OpenWrt（小米 AX3000T、红米 AX6000、360T7 等）
RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=yes -C linker=rust-lld" \
  cargo build --release --target aarch64-unknown-linux-musl

# x86_64 OpenWrt 静态编译
RUSTFLAGS="-C target-feature=+crt-static" \
  cargo build --release --target x86_64-unknown-linux-musl
```

### 2. 部署安装到 OpenWrt

按 `openwrt/` 目录结构放入编译好的 `usr/bin/mini-vless` 并上传至路由器 `/tmp/`（Dropbear 需使用 `scp -O`），运行安装脚本：

```sh
sh ./install.sh
```

`install.sh` 会保留已有 `/etc/mini-vless/config.toml`（自动把旧的 `127.0.0.1:` 监听迁移为 `0.0.0.0:`），并自动写入每 3 天更新国内 IP 表的 `cron` 任务（`15 4 */3 * * /etc/mini-vless/update-cn.sh --reload`）。

### 3. 多节点导入、切换与测活

含 `mlkem768x25519plus` + `pqv` 的链接通常超过 4 KB，**务必通过文件或 `-` 导入**，以免被 SSH 终端行缓冲区截断。单个文件支持 **一次放入多条 `vless://` 链接**（换行分隔或 Base64 订阅内容）：

```sh
cat > /tmp/uri.txt <<'EOF'
vless://...#Node-HK
vless://...#Node-SG
EOF

# 默认追加/合并到节点池 /etc/mini-vless/nodes.toml（不清空已有节点）
/etc/init.d/mini-vless import /tmp/uri.txt

# 追加并立即切换到本次导入的第一条节点
/etc/init.d/mini-vless import /tmp/uri.txt --use

# 覆盖（清空原节点池并重新导入）
/etc/init.d/mini-vless import /tmp/uri.txt --replace
rm -f /tmp/uri.txt

# 节点管理与连通性检测
/etc/init.d/mini-vless list              # 查看所有节点（* 表示当前启用）
/etc/init.d/mini-vless use 2             # 按编号或名称切换并自动重启
/etc/init.d/mini-vless remove 2          # 删除指定节点
/etc/init.d/mini-vless check             # 检测当前节点（握手耗时、总耗时、出口 IP/地区/机房）
/etc/init.d/mini-vless check all         # 并发检测节点池里全部节点
```

导入与切换会自动同步当前节点至 `/etc/mini-vless/config.toml`（守护进程本身不增加任何常驻内存开销）、启用开机自启、加载 `nftables` 并联动 `chinadns-ng`。已有单节点 `config.toml` 会在首次执行管理命令时自动迁移进 `nodes.toml`。

### 4. 一键启停

```sh
/etc/init.d/mini-vless stop     # 停用透明代理与分流 DNS，恢复路由器纯直连状态
/etc/init.d/mini-vless start    # 一键开启透明代理与防污染 DNS
/etc/init.d/mini-vless restart  # 重启生效
```

---

## 配置与命令行参考

### `/etc/mini-vless/config.toml`

```toml
listen = "0.0.0.0:10800"
udp_listen = "0.0.0.0:10801"     # 设为 "" 可关闭 UDP TPROXY
workers = 0                      # 0 表示自动匹配 CPU 核心数；可设为 2 严控线程开销
server = "your.server.ip"
port = 443
uuid = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
sni = "www.example.com"
public_key = "Base64UrlPubKey"
short_id = "0123456789abcdef"    # 可为空 ""
encryption = "none"              # "none" 或 "mlkem768x25519plus.<native|xorpub|random>.<0rtt|1rtt>..."
fingerprint = "chrome140"        # 支持 "chrome140" 或 "chrome"
flow = "xtls-rprx-vision"        # 支持 "xtls-rprx-vision" 或 ""
mldsa65_verify = ""              # 可选 REALITY pqv 公钥
```

### 命令行参数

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

### 常用环境变量与维护命令

- `MINI_VLESS_WORKERS=2`：限制工作线程数。
- `MINI_VLESS_NO_DNS=1`：启动服务时不自动接管 `chinadns-ng` 与 `dnsmasq`。
- `MINI_VLESS_NO_NFT=1`：启动时不自动加载 `nftables` 规则。
- `LAN_IFACE=br-lan`：覆盖 `nft-rules.sh` 中的 LAN 桥接接口名（默认自动读取 `uci get network.lan.device`）。
- 手动更新国内 IPv4 段并热重载：
  ```sh
  /etc/mini-vless/update-cn.sh --reload
  ```

更详细的硬件适配与排障说明见 [openwrt/DEPLOY.md](openwrt/DEPLOY.md)。

---

## 开源协议与免责声明

本项目基于 [MIT License](LICENSE) 开源，仅用于合法的网络技术研究与个人路由器性能优化；请遵守所在地区的相关法律法规。
