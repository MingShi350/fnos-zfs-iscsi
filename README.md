# ZFS iSCSI 管理器 (`fnos-zfs-iscsi`)

> **⚠️ 重要互斥声明（安装前必看）**
> 本工具与系统官方「iSCSI」应用（`trim.iscsi`）**互斥，不可同时使用**。
> 原因：官方 `iscsimgr_service` 启动或异常重启时会执行 LIO `clearconfig` 清空内核全部 Target，卸载官方应用时也会删除内核中所有在线 Target。
> - **如果你还有 ext4 / btrfs 阵列正在使用官方 iSCSI，请勿使用本工具**（本工具检测到官方服务活跃或存在官方托管 Target 时，会自动进入只读安全锁定模式，拒绝修改 Target 以防数据损坏）。
> - **推荐用法**：纯 ZFS iSCSI 用户直接**不要安装官方 iSCSI**；若此前已安装，请先断开所有客户端连接 → 在应用中心卸载官方 iSCSI → 再使用本工具。

为 **ZFS 存储池** 提供原生 **zvol + Linux 内核 LIO iSCSI** 图形化管理应用（`.fpk`），纯 Python 3.11 标准库编写，零外部依赖，代码完全开源可审计。

## 安全与权限分离架构（v1.3.0）

- **非 root Web 前端 + 系统统一网关**：Web/API 页面进程严格以低权限非 root 专属应用用户（`fnos-zfs-iscsi`）运行，**不监听任何外部 TCP 端口**，仅通过系统统一网关 `gatewaySocket`（`app.sock`）以桌面 `iframe` 接入；
- **强制管理员鉴权**：每个页面和 API 请求都强制校验系统网关注入的管理员身份头（`X-Trim-Isadmin`），未登录或非管理员一律 `403` 拒绝，彻底杜绝匿名远程访问；
- **无网络端口的本地特权执行器**：底层 ZFS 与 LIO configfs 写操作收敛在仅监听本地私有 Unix Socket（`0660 root:nogroup`）的 `privileged_worker.py` 中，仅接受固定白名单指令，不接受任何外部网络连接。

## 核心特性

- **新手首次启动向导**：4 步交互式引导（环境与安全体检 → 开机自动/手动挂载策略 → 一键建盘并导出 Target → Windows 持久连接、首次 GPT/NTFS 格式化与关机断开指引），随时可在顶部重开；
- **零外部依赖**：直接操作 `/sbin/zfs` 与 Linux `/sys/kernel/config/target`，不依赖官方 `trim.iscsi` 或 `targetcli`；
- **场景化 zvol 预设**：
  - *大模型 / 影音大文件*：`volblocksize=128K`、`compression=off`、`primarycache=metadata`（读大模型不占 NAS 内存、不刷爆 ARC）
  - *游戏盘 / 通用高速盘*：`volblocksize=64K`、`compression=lz4`、`primarycache=all`
  - *虚拟机 / 数据库*：`volblocksize=16K`、`compression=lz4`、`logbias=latency`、精简置备
- **数据安全护栏**：
  - 支持**开机自动挂载 / 开机后手动确认挂载**两级策略（全局开关 + 单 Target 独立开关）；
  - 持久化 `vpd_unit_serial`（UUID），防止重启后 Windows 盘符漂移，并支持 **Target 配置一键导出 / 导入备份（`.json`）**；
  - 实时检测活跃客户端会话（显示 Initiator IQN 与客户端 IP），**有活跃连接时禁止停用/删除 Target**；
  - 升级或重启本应用时**不会断开已挂载的 LIO Target**；卸载应用也**绝不删除用户 zvol 数据**；
  - **三态官方 iSCSI 冲突防护**：自动检测官方 `iscsimgr_service` 运行状态与官方 `fileio`/`fnnas` Target，发现活跃冲突时自动锁定 Target 写操作，绝不私自修改系统 systemd 文件。
- **平滑接管已有配置**：如果你之前已手工创建过 LIO Target，安装后可直接在界面点「一键接管」纳入持久化管理，无需中断现有连接。
- **兼容系统原生快照**：内置快照只读查看，清晰标注系统 1.2+ 原生 `UTC_*` 快照，不自建重复 cron。

## 安装与使用

1. 前往本仓库 [Releases 页面](https://github.com/MingShi350/fnos-zfs-iscsi/releases) 下载最新版的已签名 `.fpk` 安装包（或在应用商店直接安装）；
2. 若此前安装过官方「iSCSI」应用，请先断开所有客户端连接并在应用中心**卸载官方 iSCSI**；
3. 以管理员账号登录 NAS 桌面，点击 **ZFS iSCSI 管理器** 图标即可在窗口内直接打开，按 4 步「新手向导」完成建盘、导出与 Windows 连接。

## 自行打包（开发者）

```bash
cd fnos-zfs-iscsi
# 使用飞牛开发者证书正式签名打包
fnpack build
# 或本地无签名调试打包
fnpack build --nosign
```

## 重要提醒

- **平台兼容性说明**：本应用已在 **x86_64 1.2+** 系统实机验证通过（依赖系统 1.2 统一网关 `gatewaySocket`）。
- **重启或关机 NAS 前，请务必先在 Windows 断开 iSCSI 连接**，避免 NTFS 延迟写入未落盘导致文件系统/MFT 损坏；
- **NTFS 不是集群文件系统**：请勿让两台主机同时以读写模式挂载同一个 iSCSI Target。
