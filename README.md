# luci-app-zwrt-turboacc

**ZWRT 网络加速中心（TurboACC）** —— 基于 [Arthur97172/luci-app-turboacc](https://github.com/Arthur97172/luci-app-turboacc) 深度适配 ImmortalWrt 上游（`firewall4` / `nftables` / Linux 6.12–6.18+）与社区实战经验重构的独立通用插件。

## 核心进化与 ImmortalWrt 上游适配

1. **全架构自包含（`PKGARCH:=all`，免 `luci.mk` 与外部补丁）**
   - 原生支持 ARM64（MT798x / IPQ / RK3588 / 树莓派）、x86_64 等全平台，直接纳入 ZWRT ImageBuilder 1~3 分钟快速重打包（Fast-Repack）。
   - 保留 `/etc/config/turboacc` 配置名与 `luci.turboacc` ubus 兼容接口，内置 **Arthur97172 / 经典 chenmozhijin / 既有 `firewall` 配置自动迁移** 与旧版 Lua 残留清理。

2. **真实 `nftables` 核验（告别“伪开启”假象）**
   - 直接解析 `nft list flowtables` 核验 **`flags offload`** 硬件流表是否真正激活，区分「硬件分载运行中」与「`fw4` 遇 USB 5G 网卡/虚拟接口自动降级为软件分载」；
   - 仅查询 `srcnat`/`dstnat` 链核验 Full-Cone NAT 实态，彻底避免在 OpenClash / sing-box 大型 GeoIP 集合下执行 `nft list ruleset` 带来的 CPU 尖峰；
   - 原生兼容 ImmortalWrt 上游 `fw4.uc` 的 `fullcone: ["bool"]` 架构与 `fullcone6`。

3. **透明代理与 SQM 实时冲突体检（社区高频痛点直击）**
   - 自动探测活跃的透明代理（**OpenClash / Open-Box / sing-box / HomeProxy / PassWall / Nikki / Mihomo / SSR+ / DAE**）及 **SQM QoS**；
   - 当透明代理与硬件流分载/SFE/HNAT 共存、或 SQM 与流分载冲突时，即时给出明确提示并提供 **「一键应用推荐预设」**。

4. **完整加速栈一屏统筹**
   - **4 大场景一键预设**：`极速硬件直连` / `代理兼容均衡（推荐）` / `游戏低延迟 NAT1` / `纯净排障 / SQM 友好`；
   - **MediaTek WED 持久化**：同步维护 `/etc/modules.d/mt7915e`（或 `mt7996e`）`wed_enable=Y/N` 启动参数并诚实提示是否需要重启生效；
   - **TCP 拥塞控制自动发现**：自动扫描 `/lib/modules/<kernel>/tcp_*.ko*` 并按需 `modprobe tcp_bbr`；
   - **多核 Packet Steering / RFS**：直接联动 ImmortalWrt 原生 `network.@globals[0].packet_steering`（`0/1/2` 全核）与 `steering_flows` 流表深度；
   - **实时诊断面板**：展示 `flowtable ft` 绑定网卡、Conntrack 连接数负载条、活跃 nftables 表及 `fw4.uc` 能力矩阵。

## 固件选包示例

```text
CONFIG_PACKAGE_luci-app-zwrt-turboacc=y
CONFIG_PACKAGE_kmod-nft-offload=y
CONFIG_PACKAGE_kmod-nft-fullcone=y
CONFIG_PACKAGE_kmod-tcp-bbr=y
```

## 命令行与 RPC

```sh
ubus call luci.zwrt_turboacc summary
ubus call luci.turboacc getStatus
/usr/share/ucode/zwrt_turboacc/main.uc summary
```

## 致谢与许可

本项目衍生自 [Arthur97172/luci-app-turboacc](https://github.com/Arthur97172/luci-app-turboacc)，遵循 **GPL-3.0-only** 开源协议。
