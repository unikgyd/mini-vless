# mini-vless

**[English](README.md)** | 简体中文

> **配套服务端**：原生搭配 **[`mini-reality`](https://github.com/unikgyd/mini-reality)** —— 专为云端 `x86_64`（GCP / AWS）和 `aarch64`（甲骨文 ARM / Graviton）打造的极致性能纯 Rust VLESS + REALITY 服务端。
>
> ```text
> 1. 云服务器部署 mini-reality  ──▶  mini-reality show-link -c /etc/mini-reality/config.toml
> 2. 路由器导入节点链接         ──▶  /etc/init.d/mini-vless import /tmp/uri.txt
> 3. 一键端到端测活             ──▶  /etc/init.d/mini-vless check
> ```

专为 **128 MB / 256 MB 内存 OpenWrt 路由器** 打造的纯 Rust 极简透明代理客户端：砍掉一切历史包袱与多协议臃肿代码，只做 **VLESS + REALITY（含全套后量子密码）+ `xtls-rprx-vision` + UDP TPROXY（XUDP）**，配合内核态 `nftables` 大陆 IP 分流与一键联动 `chinadns-ng` 防污染 DNS。

无 Go 运行时与 GC 停顿、无 `geoip.dat` / `geosite.dat` 规则树常驻开销、无多余 Web/面板服务。

---

## 实测极低内存表现

在 **小米 AX3000T RD03v2**（`qualcommax/ipq50xx`、`aarch64_cortex-a53`、可用内存约 170.7 MiB）真实上网环境、**33 个活跃连接 / Socket** 下的实测数据：

| 进程 | 静态二进制体积 | 常驻物理内存 (`VmRSS`) | 独占堆 (`RssAnon`) | 历史峰值 (`VmHWM`) | 线程数 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`mini-vless`** | **1.2–1.6 MiB** (`aarch64` / `x86_64`) | **3.21 MiB** (`3288 kB`) | `2.19 MiB` | `5.89 MiB` | 3 |
| **`chinadns-ng`** *(可选分流 DNS)* | — | **3.15 MiB** (`3228 kB`) | `2.92 MiB` | `3.15 MiB` | 1 |
| **整套网关合计** | — | **6.36 MiB** | `5.11 MiB` | `9.04 MiB` | 4 |

相比动辄 30–100+ MiB 内存占用的多协议 Go 内核，整套连同防污染分流 DNS 仅占 **约 6.4 MiB**，128 MB 级硬路由也能长期稳定高并发运行。

---

## AI Agent 部署手册

以下步骤专为 AI Agent / 自动化脚本编写，按顺序执行即可在 OpenWrt 上完成无交互部署与验收。

### Step A — 环境预检（在 OpenWrt 上执行）

```sh
uname -m
cat /etc/openwrt_release
free -m
which nft dnsmasq chinadns-ng || true
uci get network.lan.device || echo "br-lan"
```

### Step B — 下载并校验最新 Release 安装包

根据 `uname -m` 匹配 [`unikgyd/mini-vless` Releases](https://github.com/unikgyd/mini-vless/releases/latest) 的对应压缩包：

| `uname -m` | Release 文件名后缀 | 常见设备 |
| :--- | :--- | :--- |
| `aarch64` | `aarch64-musl.tar.gz` | 小米 AX3000T、红米 AX6000、奇虎 360T7、树莓派 4/5 |
| `x86_64` | `x86_64-musl.tar.gz` | x86_64 软路由 / 虚拟机 |
| `armv7l`（硬浮点） | `armv7hf-musl.tar.gz` | ARMv7hf 路由器 |
| `armv7l`（软浮点） | `armv7sf-musl.tar.gz` | ARMv7sf 路由器 |
| `riscv64` | `riscv64-musl.tar.gz` | RISC-V 开发板 |

在联网工作机下载、校验 SHA256，并用 `scp -O`（OpenWrt Dropbear 必须加 `-O`）上传至路由器：

```sh
ARCH="aarch64"   # 按 Step A 修改: aarch64 | x86_64 | armv7hf | armv7sf | riscv64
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

### Step C — 安装与导入节点（在 OpenWrt 上执行）

```sh
cd /tmp
TAR=$(ls -1 mini-vless-v*-musl.tar.gz | head -n 1)
tar -xzf "$TAR"
DIR="${TAR%-musl.tar.gz}"
sh "/tmp/${DIR}/install.sh"
rm -rf "/tmp/${TAR}" "/tmp/${DIR}"
```

获取 `vless://` 链接（例如从配套服务端 [`mini-reality`](https://github.com/unikgyd/mini-reality) 执行 `mini-reality show-link -c /etc/mini-reality/config.toml`），写入 `/tmp/uri.txt`（支持单文件多条链接或 Base64 订阅），导入后立即清理临时文件：

```sh
cat > /tmp/uri.txt <<'EOF'
vless://...
EOF

# 追加到 /etc/mini-vless/nodes.toml 并立即启用（清空覆盖可加 --replace）
/etc/init.d/mini-vless import /tmp/uri.txt --use
rm -f /tmp/uri.txt
```

### Step D — 验收清单（在 OpenWrt 上执行）

```sh
# 1. 端到端测活（期待输出 OK、http=200、exit=<VPS_IP>、loc=、colo=）
/etc/init.d/mini-vless check

# 2. 检查 nftables 规则（确认 @cn4、redirect :10800、tproxy :10801、Tailscale UDP 41641 return）
nft list table ip mini_vless | head -n 45

# 3. 检查服务状态与内存占用
/etc/init.d/mini-vless status
grep -E '^(VmRSS|RssAnon|VmHWM|Threads):' /proc/$(pidof mini-vless)/status
```

从 **LAN 客户端**（非路由器本机 Shell）验证出口 IP：
```sh
curl -fsS http://1.0.0.1/cdn-cgi/trace -H "Host: cp.cloudflare.com"
```

### Step E — AI Agent 避坑红线

- **严禁把 >4 KB 后量子链接（`mlkem768x25519plus` + `pqv`）直接塞进 SSH 命令行参数**：TTY 行缓冲区会在 4096 字节处静默截断，必须写入 `/tmp/uri.txt` 或走 stdin `-`，导入后立即删除。
- **严禁给路由器本机 `output` 加全局重定向规则**：`mini-vless` 只代理局域网终端流量（开启分流 DNS 时仅精准放行/劫持 `{1.1.1.1, 8.8.8.8} tcp/53`）。在路由器上测试连通性请用 `/etc/init.d/mini-vless check`，不要直接 `curl ip.sb`。
- **上传到 OpenWrt Dropbear 必须使用 `scp -O`**。
- **保持 `listen = "0.0.0.0:10800"`**（禁止改成 `127.0.0.1:10800`）。`install.sh` 会保留已有 `/etc/mini-vless/config.toml` 并自动迁移旧版监听地址。
- **一键回滚**：`/etc/init.d/mini-vless stop` 即可关闭透明代理并无痕恢复路由器直连 DNS。
- **严禁泄露凭据**：不得将真实 `vless://` 链接、UUID 或私钥提交至代码库或公开日志。

---

## 架构图

```text
[局域网终端]
     │
     ├─ TCP/UDP :53 ──▶ nftables 劫持 :53 ─▶ dnsmasq ─▶ chinadns-ng (127.0.0.1:5353)
     │                                                      ├─ 国内域名 ──▶ 直连运营商 DNS
     │                                                      └─ 国外域名 ──▶ tcp://1.1.1.1 (经 mini-vless，屏蔽 AAAA)
     │
     ├─ 局域网 / 保留网段 / @cn4 / Tailscale UDP 41641 ──▶ 宽带直连 (nftables return)
     │
     └─ 海外 TCP & UDP ──▶ nftables redirect :10800 / tproxy :10801
                                  │
                                  ▼
                            [mini-vless (Rust)]
                              1. SO_ORIGINAL_DST / IP_RECVORIGDSTADDR 还原目标
                              2. REALITY (多指纹 + X25519MLKEM768 + 可选 pqv ML-DSA-65)
                              3. 可选 VLESS 后量子加密 (mlkem768x25519plus，0-RTT/1-RTT)
                              4. VLESS + xtls-rprx-vision (TLS 1.3 直通零额外拷贝) / XUDP
```

---

## 支持特性

- **VLESS + REALITY（TLS 1.3）**：
  - 多指纹 ClientHello（`fp`）：支持 **`chrome`**、**`chrome140`**、**`edge`**、**`firefox`**（Firefox 135+ 含 `X25519MLKEM768`）、**`safari`** / **`ios`**（Safari 18 仅 `X25519`）与 **`random`** / **`randomized`** 每连接随机轮换。
  - 预展开硬件加速 AEAD 密钥，原地 `encrypt_in_place_detached` / `decrypt_in_place_detached` 零中间分配。
  - 支持 TLS 1.3 `KeyUpdate` 握手后密钥轮换。
  - 支持可选 REALITY **`pqv`（`ML-DSA-65`）** 证书后量子验签（`fips204`）。
- **VLESS 后量子加密（`mlkem768x25519plus`）**：
  - 支持 `native`、`xorpub`、`random` 三种模式。
  - 支持 `0rtt`（带 ticket 缓存与失效自动回退）与 `1rtt`。
  - 支持单 `X25519`（32B）、单 `ML-KEM-768`（1184B）或**多密钥串联加密**与自定义 padding 分布。
- **`xtls-rprx-vision` 与 `xtls-rprx-vision-udp443`**：内层 TLS 1.3 握手完成后自动切换 direct-copy 零拷贝转发。
- **完整 TCP + UDP 透明代理**：
  - TCP 通过 `nftables redirect`（`SO_ORIGINAL_DST`）。
  - UDP 通过 `nftables tproxy`（`IP_TRANSPARENT`、`IP_RECVORIGDSTADDR`、`SO_REUSEPORT` 回包）+ **XUDP** 多路复用。
  - 若固件缺少 `kmod-nft-tproxy` / `ip-full`，自动降级为纯 TCP 模式并丢弃海外 STUN 端口（`3478/5349/19302`）防止 WebRTC 泄露。
- **多节点池管理 & 真链路测活**：
  - 支持单条/多条/Base64 订阅导入，默认追加合并或 `--replace` 覆盖。
  - `check [index|name|all]` 走完整 REALITY + PQ + VLESS + Vision 栈探测 `1.0.0.1:80`（`Host: cp.cloudflare.com`），输出握手耗时、总耗时、HTTP `200`、出口 IP、国家地区与机房 `colo`。
  - 链接省略 `security=reality` 但包含 `pbk=` 时自动识别为 REALITY。
- **OpenWrt 单开关无痕切换 & 路由器友好细节**：
  - `/etc/init.d/mini-vless start | stop | restart`（或 LuCI「系统 -> 启动项」）单服务同时管理 `mini-vless` 与 `chinadns-ng`，并自动切换/恢复 `dnsmasq`。
  - 开启分流 DNS 时自动劫持局域网所有 `:53` 明文 DNS 查询，终端写死 `223.5.5.5` 或 `1.1.1.1` 也不会被污染。
  - 默认放行 **Tailscale** `UDP 41641`（`sport`/`dport`），保证 STUN 与 WireGuard P2P 打洞走真实宽带出口，不放行 `3478`。
  - `install.sh` 自动安装 **每 3 天更新一次** 大陆 IPv4 表（`@cn4`）的定时任务（`15 4 */3 * *`）。

---

## 从源码编译

需安装 Rust（ARM64 路由器添加 `aarch64-unknown-linux-musl`，x86_64 路由器添加 `x86_64-unknown-linux-musl`）：

```sh
# 交叉编译 aarch64 OpenWrt（小米 AX3000T、红米 AX6000、360T7 等）
RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=yes -C linker=rust-lld" \
  cargo build --release --target aarch64-unknown-linux-musl

# x86_64 OpenWrt 静态编译
RUSTFLAGS="-C target-feature=+crt-static" \
  cargo build --release --target x86_64-unknown-linux-musl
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
fingerprint = "chrome140"        # chrome|chrome140|edge|firefox|safari|ios|random|randomized
flow = "xtls-rprx-vision"        # "xtls-rprx-vision"、"xtls-rprx-vision-udp443" 或 ""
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
- 手动更新国内 IPv4 段并热重载：`/etc/mini-vless/update-cn.sh --reload`

更详细的硬件适配与排障说明见 [openwrt/DEPLOY.md](openwrt/DEPLOY.md)。

---

## 开源协议与免责声明

本项目基于 [MIT License](LICENSE) 开源，仅用于合法的网络技术研究与个人路由器性能优化；请遵守所在地区的相关法律法规。
