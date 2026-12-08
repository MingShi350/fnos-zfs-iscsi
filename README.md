# fnOS ZFS iSCSI 管理器 (`fnos-zfs-iscsi`)

> **⚠️ 重要互斥声明（安装前必看）**
> 本工具与飞牛官方「iSCSI」应用（`trim.iscsi`）**互斥，不可同时使用**。
> 原因：官方 `iscsimgr_service` 启动或异常重启时会执行 LIO `clearconfig` 清空内核全部 Target，卸载官方应用时也会删除内核中所有在线 Target。
> - **如果你还有 ext4 / btrfs 阵列正在使用官方 iSCSI，请勿使用本工具**（本工具检测到官方服务活跃或存在官方托管 Target 时，会自动进入只读安全锁定模式，拒绝修改 Target 以防数据损坏）。
> - **推荐用法**：纯 ZFS iSCSI 用户直接**不要安装官方 iSCSI**；若此前已安装，请先断开所有客户端连接 → 在应用中心卸载官方 iSCSI → 再使用本工具。

为 **飞牛 fnOS** 的 **ZFS 存储池** 提供原生 **zvol + Linux 内核 LIO iSCSI** 图形化管理应用（`.fpk`）。

## 为什么做这个工具？

- 飞牛官方 iSCSI 应用目前不支持 ZFS 存储池，且 `iscsimgr_service` 每次启动都会执行 `clearconfig` 清空手工 Target；
- 相比 SMB 共享大模型/大文件，ZFS `zvol` + `primarycache=metadata` 走内核块层，**读大文件完全不占 NAS 内存（不刷爆 ZFS ARC）**，且单流吞吐更高；
- 相比 Docker，原生 `.fpk` 零虚拟化开销、零第三方依赖（纯 Python 3.11 标准库直接操作 `/sbin/zfs` 与 Linux `/sys/kernel/config/target`），代码全部可读可审计。

## 核心特性

- **新手首次启动向导**：4 步交互式引导（环境体检与密码保护 → 开机自动/手动挂载策略 → 一键建盘并导出 Target → Windows 持久连接、首次 GPT/NTFS 格式化与关机断开指引），随时可在顶部重开；
- **零外部依赖**：不依赖官方 `trim.iscsi` 和 `targetcli`，直接通过内核 configfs 管理 LIO。
- **场景化 zvol 预设**：
  - *大模型 / 影音大文件*：`volblocksize=128K`、`compression=off`、`primarycache=metadata`（省内存核心）
  - *游戏盘 / 通用高速盘*：`volblocksize=64K`、`compression=lz4`、`primarycache=all`
  - *虚拟机 / 数据库*：`volblocksize=16K`、`compression=lz4`、`logbias=latency`、精简置备
- **数据安全护栏**：
  - 支持**开机自动挂载 / 开机后手动确认挂载**两级策略（全局开关 + 单 Target 独立开关），既能开机无感重连，也能在每次重启后人工确认 ZFS 池正常再手动上线；
  - 持久化 `vpd_unit_serial`（UUID），防止重启后 Windows 盘符漂移，并支持 **Target 配置一键导出 / 导入备份（`.json`）**；
  - 实时检测活跃客户端会话（显示 Initiator IQN 与客户端 IP），**有活跃连接时禁止停用/删除 Target**；
  - 升级或重启本应用时**不会断开已挂载的 LIO Target**；卸载应用也**绝不删除用户 zvol 数据**；
  - **三态官方 iSCSI 冲突防护**：自动检测官方 `iscsimgr_service` 运行状态与官方 `fileio`/`fnnas` Target，发现活跃冲突时自动锁定 Target 写操作，绝不私自修改系统 systemd 文件。
- **平滑接管已有配置**：如果你之前已手工创建过 LIO Target，安装后可直接在界面点「一键接管」纳入持久化管理，无需中断现有连接。
- **兼容 fnOS 原生快照**：内置快照只读查看，清晰标注飞牛官方 `UTC_*` 系统快照，不自建重复 cron。
- **Windows 一键指引**：每个 Target 自动生成管理员 PowerShell 持久连接命令与关机前安全断开命令。

## 安装与使用

1. 前往本仓库 [Releases 页面](https://github.com/MingShi350/fnos-zfs-iscsi/releases) 下载最新版的 `fnos-zfs-iscsi.fpk`（或按下方说明自行打包）；
2. 在飞牛「应用中心」选择「手动安装」，上传 `fnos-zfs-iscsi.fpk`；
3. 若此前安装过飞牛官方「iSCSI」应用，请先断开所有客户端连接并在应用中心**卸载官方 iSCSI**；
4. 打开桌面上的 **ZFS iSCSI 管理器**（默认端口 `32680`），按首次启动的 4 步「新手向导」即可完成密码保护、开机策略设置、建盘导出以及 Windows 连接。

## 自行打包（开发者）

在装有飞牛 `fnpack` CLI 的环境中执行：

```bash
cd fnos-zfs-iscsi
# 本地调试无签名打包
fnpack build --nosign
# 或使用飞牛开发者证书签名打包
fnpack build --key developer.key --cert developer.crt
```

## 重要提醒

- **平台兼容性说明**：本应用已在 **x86_64 飞牛 fnOS 1.2+** 实机验证通过。由于采用纯 Python 3.11 标准库编写、不含任何架构相关二进制（`platform = all`），理论上兼容任何内核已编入 OpenZFS 与 LIO（`iscsi_target_mod`）模块的 ARM64 环境，但**暂未在 ARM 飞牛硬件上实测**，且低内存 ARM 盒子一般不建议运行 ZFS。
- **重启或关机 NAS 前，请务必先在 Windows 断开 iSCSI 连接**，避免 NTFS 延迟写入未落盘导致文件系统/MFT 损坏；
- **NTFS 不是集群文件系统**：请勿让两台主机同时以读写模式挂载同一个 iSCSI Target。
