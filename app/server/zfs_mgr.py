#!/usr/bin/env python3
"""ZFS pool & zvol management wrapper (zero external Python dependencies)."""

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

ZFS_BIN = shutil.which("zfs") or "/sbin/zfs"
ZPOOL_BIN = shutil.which("zpool") or "/sbin/zpool"

VALID_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
VALID_SIZE_RE = re.compile(r"^[1-9][0-9]{0,5}[GMKTB]?$", re.IGNORECASE)

PRESETS: Dict[str, Dict[str, Any]] = {
    "large_files": {
        "label": "大模型 / 影音大文件（推荐省内存）",
        "description": "128K 块 + 关闭压缩 + 仅缓存元数据（读大模型不占 NAS 内存、不刷爆 ARC）",
        "volblocksize": "128K",
        "compression": "off",
        "primarycache": "metadata",
        "secondarycache": "all",
        "logbias": "throughput",
        "sync": "standard",
        "thin": False,
    },
    "gaming_general": {
        "label": "游戏盘 / 通用高速盘",
        "description": "64K 块 + LZ4 压缩 + 全缓存（兼顾随机小文件与顺序读写速度）",
        "volblocksize": "64K",
        "compression": "lz4",
        "primarycache": "all",
        "secondarycache": "all",
        "logbias": "throughput",
        "sync": "standard",
        "thin": False,
    },
    "vm_database": {
        "label": "虚拟机 / 数据库随机 I/O",
        "description": "16K 块 + LZ4 压缩 + 低延迟日志 + 精简置备（减少写放大）",
        "volblocksize": "16K",
        "compression": "lz4",
        "primarycache": "all",
        "secondarycache": "all",
        "logbias": "latency",
        "sync": "standard",
        "thin": True,
    },
}

ALLOWED_VOLBLOCKSIZE = {"8K", "16K", "32K", "64K", "128K"}
ALLOWED_COMPRESSION = {"off", "lz4", "zstd", "on"}
ALLOWED_PRIMARYCACHE = {"all", "metadata", "none"}
ALLOWED_LOGBIAS = {"throughput", "latency"}
ALLOWED_SYNC = {"standard", "always", "disabled"}


class ZFSError(RuntimeError):
    pass


def _run(cmd: List[str], timeout: int = 30) -> str:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise ZFSError(f"未找到命令 {cmd[0]}，请确认系统已安装 OpenZFS") from exc
    except subprocess.TimeoutExpired as exc:
        raise ZFSError(f"命令执行超时: {' '.join(cmd)}") from exc
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout or "").strip()
        raise ZFSError(msg or f"命令执行失败 (code={proc.returncode})")
    return proc.stdout


def zfs_available() -> bool:
    return os.path.exists(ZFS_BIN) and os.path.exists(ZPOOL_BIN)


def list_pools() -> List[Dict[str, Any]]:
    if not zfs_available():
        return []
    out = _run(
        [
            ZPOOL_BIN,
            "list",
            "-Hp",
            "-o",
            "name,size,alloc,free,cap,health,fragmentation",
        ]
    )
    # Also fetch root mountpoints (e.g. /vol1) so fnOS users easily recognize pools
    mp_map: Dict[str, str] = {}
    try:
        mp_out = _run([ZFS_BIN, "list", "-H", "-d", "0", "-o", "name,mountpoint"])
        for line in mp_out.splitlines():
            parts = line.split("\t")
            if len(parts) >= 2:
                mp_map[parts[0]] = parts[1]
    except ZFSError:
        pass

    pools = []
    for line in out.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) < 7:
            continue
        name = parts[0]
        pools.append(
            {
                "name": name,
                "mountpoint": mp_map.get(name, ""),
                "size_bytes": _safe_int(parts[1]),
                "alloc_bytes": _safe_int(parts[2]),
                "free_bytes": _safe_int(parts[3]),
                "cap_percent": _safe_int(parts[4]),
                "health": parts[5],
                "fragmentation": parts[6],
            }
        )
    return pools


def list_zvols() -> List[Dict[str, Any]]:
    if not zfs_available():
        return []
    props = (
        "name,volsize,used,available,referenced,usedbysnapshots,"
        "volblocksize,compression,primarycache,secondarycache,"
        "logbias,sync,refreservation,creation"
    )
    out = _run([ZFS_BIN, "list", "-Hp", "-t", "volume", "-o", props])
    snap_counts = _count_snapshots_by_dataset()
    zvols = []
    for line in out.splitlines():
        if not line.strip():
            continue
        p = line.split("\t")
        if len(p) < 14:
            continue
        full_name = p[0]
        pool = full_name.split("/", 1)[0]
        short_name = full_name.split("/", 1)[1] if "/" in full_name else full_name
        dev_path = f"/dev/zvol/{full_name}"
        real_dev = os.path.realpath(dev_path) if os.path.exists(dev_path) else ""
        refres = _safe_int(p[12])
        zvols.append(
            {
                "name": full_name,
                "pool": pool,
                "short_name": short_name,
                "dev_path": dev_path,
                "real_dev": real_dev,
                "dev_exists": os.path.exists(dev_path),
                "volsize_bytes": _safe_int(p[1]),
                "used_bytes": _safe_int(p[2]),
                "avail_bytes": _safe_int(p[3]),
                "refer_bytes": _safe_int(p[4]),
                "snap_used_bytes": _safe_int(p[5]),
                "volblocksize_bytes": _safe_int(p[6]),
                "compression": p[7],
                "primarycache": p[8],
                "secondarycache": p[9],
                "logbias": p[10],
                "sync": p[11],
                "refreservation_bytes": refres,
                "thin": refres == 0,
                "creation_ts": _safe_int(p[13]),
                "snapshot_count": snap_counts.get(full_name, 0),
            }
        )
    return zvols


def _count_snapshots_by_dataset() -> Dict[str, int]:
    counts: Dict[str, int] = {}
    try:
        out = _run([ZFS_BIN, "list", "-H", "-t", "snapshot", "-o", "name"])
        for line in out.splitlines():
            if "@" in line:
                ds = line.split("@", 1)[0]
                counts[ds] = counts.get(ds, 0) + 1
    except ZFSError:
        pass
    return counts


def list_snapshots(dataset: str) -> List[Dict[str, Any]]:
    _validate_dataset_exists(dataset)
    out = _run(
        [
            ZFS_BIN,
            "list",
            "-Hp",
            "-t",
            "snapshot",
            "-s",
            "creation",
            "-o",
            "name,creation,used,referenced,written",
            dataset,
        ]
    )
    snaps = []
    for line in out.splitlines():
        if not line.strip():
            continue
        p = line.split("\t")
        if len(p) < 5:
            continue
        snap_full = p[0]
        snap_short = snap_full.split("@", 1)[1] if "@" in snap_full else snap_full
        snaps.append(
            {
                "name": snap_full,
                "short_name": snap_short,
                "is_fnos_managed": snap_short.startswith("UTC_"),
                "creation_ts": _safe_int(p[1]),
                "used_bytes": _safe_int(p[2]),
                "refer_bytes": _safe_int(p[3]),
                "written_bytes": _safe_int(p[4]),
            }
        )
    return snaps


def create_zvol(
    pool: str,
    name: str,
    size_gb: int,
    volblocksize: str = "128K",
    compression: str = "off",
    primarycache: str = "metadata",
    logbias: str = "throughput",
    sync: str = "standard",
    thin: bool = False,
) -> Dict[str, Any]:
    pools = {p["name"] for p in list_pools()}
    if pool not in pools:
        raise ZFSError(f"ZFS 池不存在: {pool}")
    if not VALID_NAME_RE.match(name):
        raise ZFSError("卷名称仅允许字母、数字、点、下划线和短横线，且须以字母或数字开头")
    if not isinstance(size_gb, int) or size_gb < 1 or size_gb > 1_000_000:
        raise ZFSError("容量必须是 1 ~ 1000000 GB 的整数")
    if volblocksize not in ALLOWED_VOLBLOCKSIZE:
        raise ZFSError(f"不支持的 volblocksize: {volblocksize}")
    if compression not in ALLOWED_COMPRESSION:
        raise ZFSError(f"不支持的 compression: {compression}")
    if primarycache not in ALLOWED_PRIMARYCACHE:
        raise ZFSError(f"不支持的 primarycache: {primarycache}")
    if logbias not in ALLOWED_LOGBIAS:
        raise ZFSError(f"不支持的 logbias: {logbias}")
    if sync not in ALLOWED_SYNC:
        raise ZFSError(f"不支持的 sync: {sync}")

    full_name = f"{pool}/{name}"
    cmd = [ZFS_BIN, "create"]
    if thin:
        cmd.append("-s")
    cmd += [
        "-V",
        f"{size_gb}G",
        "-o",
        f"volblocksize={volblocksize}",
        "-o",
        f"compression={compression}",
        "-o",
        f"primarycache={primarycache}",
        "-o",
        "secondarycache=all",
        "-o",
        f"logbias={logbias}",
        "-o",
        f"sync={sync}",
        full_name,
    ]
    _run(cmd, timeout=60)
    # Wait briefly for udev symlink /dev/zvol/... to appear
    subprocess.run(["udevadm", "settle", "--timeout=5"], capture_output=True, check=False)
    for z in list_zvols():
        if z["name"] == full_name:
            return z
    raise ZFSError(f"zvol 已创建但读取失败: {full_name}")


def resize_zvol(full_name: str, new_size_gb: int) -> Dict[str, Any]:
    target = _find_zvol(full_name)
    if not target:
        raise ZFSError(f"zvol 不存在: {full_name}")
    new_bytes = int(new_size_gb) * (1024 ** 3)
    if new_bytes <= target["volsize_bytes"]:
        raise ZFSError("为防止破坏文件系统，仅支持在线扩容（新容量必须大于当前容量）")
    _run([ZFS_BIN, "set", f"volsize={int(new_size_gb)}G", full_name])
    updated = _find_zvol(full_name)
    if not updated:
        raise ZFSError("扩容后无法读取 zvol 状态")
    return updated


def update_zvol_props(
    full_name: str,
    compression: Optional[str] = None,
    primarycache: Optional[str] = None,
    logbias: Optional[str] = None,
    sync: Optional[str] = None,
) -> Dict[str, Any]:
    if not _find_zvol(full_name):
        raise ZFSError(f"zvol 不存在: {full_name}")
    updates = []
    if compression is not None:
        if compression not in ALLOWED_COMPRESSION:
            raise ZFSError(f"不支持的 compression: {compression}")
        updates.append(f"compression={compression}")
    if primarycache is not None:
        if primarycache not in ALLOWED_PRIMARYCACHE:
            raise ZFSError(f"不支持的 primarycache: {primarycache}")
        updates.append(f"primarycache={primarycache}")
    if logbias is not None:
        if logbias not in ALLOWED_LOGBIAS:
            raise ZFSError(f"不支持的 logbias: {logbias}")
        updates.append(f"logbias={logbias}")
    if sync is not None:
        if sync not in ALLOWED_SYNC:
            raise ZFSError(f"不支持的 sync: {sync}")
        updates.append(f"sync={sync}")
    for kv in updates:
        _run([ZFS_BIN, "set", kv, full_name])
    return _find_zvol(full_name) or {}


def destroy_zvol(full_name: str, recursive: bool = False) -> None:
    if not _find_zvol(full_name):
        raise ZFSError(f"zvol 不存在: {full_name}")
    # Check if fnOS snapshots exist when recursive is requested
    snaps = list_snapshots(full_name)
    if snaps and not recursive:
        raise ZFSError(
            f"该 zvol 上存在 {len(snaps)} 个快照，必须勾选“同时删除关联快照”才能销毁（注意：包含 fnOS 系统快照时请谨慎）"
        )
    cmd = [ZFS_BIN, "destroy"]
    if recursive:
        cmd.append("-r")
    cmd.append(full_name)
    _run(cmd, timeout=60)


def get_arc_stats() -> Dict[str, Any]:
    stats: Dict[str, Any] = {
        "arc_size_bytes": 0,
        "arc_max_bytes": 0,
        "mem_total_bytes": 0,
        "mem_avail_bytes": 0,
    }
    try:
        arc_max_path = Path("/sys/module/zfs/parameters/zfs_arc_max")
        if arc_max_path.exists():
            stats["arc_max_bytes"] = _safe_int(arc_max_path.read_text().strip())
    except OSError:
        pass
    try:
        arcstats = Path("/proc/spl/kstat/zfs/arcstats")
        if arcstats.exists():
            for line in arcstats.read_text().splitlines():
                parts = line.split()
                if len(parts) >= 3:
                    if parts[0] == "size":
                        stats["arc_size_bytes"] = _safe_int(parts[2])
                    elif parts[0] == "c_max" and stats["arc_max_bytes"] == 0:
                        stats["arc_max_bytes"] = _safe_int(parts[2])
    except OSError:
        pass
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                stats["mem_total_bytes"] = _safe_int(line.split()[1]) * 1024
            elif line.startswith("MemAvailable:"):
                stats["mem_avail_bytes"] = _safe_int(line.split()[1]) * 1024
    except OSError:
        pass
    return stats


def _find_zvol(full_name: str) -> Optional[Dict[str, Any]]:
    for z in list_zvols():
        if z["name"] == full_name:
            return z
    return None


def _validate_dataset_exists(dataset: str) -> None:
    if not _find_zvol(dataset):
        raise ZFSError(f"zvol 不存在: {dataset}")


def _safe_int(val: str) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return 0
