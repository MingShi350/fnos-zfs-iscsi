#!/usr/bin/env python3
"""Pure Linux configfs LIO iSCSI target manager (zero targetcli dependency)."""

import os
import re
import socket
import subprocess
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

CONFIGFS_ROOT = Path("/sys/kernel/config")
TARGET_ROOT = CONFIGFS_ROOT / "target"
IBLOCK_ROOT = TARGET_ROOT / "core" / "iblock_0"
ISCSI_ROOT = TARGET_ROOT / "iscsi"

IQN_RE = re.compile(r"^iqn\.[0-9]{4}-[0-9]{2}\.[a-z0-9.-]+:[a-z0-9._:-]+$")
BACKSTORE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")


class LIOError(RuntimeError):
    pass


def ensure_kernel_ready() -> None:
    """Load required LIO kernel modules and ensure configfs is mounted."""
    for mod in ("configfs", "target_core_mod", "target_core_iblock", "iscsi_target_mod"):
        subprocess.run(["modprobe", mod], capture_output=True, check=False)
    if not TARGET_ROOT.exists():
        if not CONFIGFS_ROOT.exists():
            raise LIOError("内核未启用 configfs (/sys/kernel/config 不存在)")
        subprocess.run(
            ["mount", "-t", "configfs", "none", str(CONFIGFS_ROOT)],
            capture_output=True,
            check=False,
        )
    if not TARGET_ROOT.exists():
        raise LIOError("内核 LIO 目标子系统未就绪 (/sys/kernel/config/target 不可访问)")


def detect_official_targets() -> List[Dict[str, str]]:
    """Detect live LIO targets that appear to belong to fnOS official trim.iscsi
    (e.g. fileio backstores or *.com.fnnas:* IQNs)."""
    found: List[Dict[str, str]] = []
    if not ISCSI_ROOT.exists():
        return found
    try:
        entries = sorted(ISCSI_ROOT.iterdir(), key=lambda p: p.name)
    except OSError:
        return found
    for entry in entries:
        if not entry.is_dir() or not entry.name.startswith("iqn."):
            continue
        iqn = entry.name
        reasons: List[str] = []
        if ".fnnas:" in iqn or ".fnos-official:" in iqn:
            reasons.append("官方 IQN")
        lun_root = entry / "tpgt_1" / "lun"
        if lun_root.is_dir():
            for lun_item in lun_root.iterdir():
                if not lun_item.is_dir():
                    continue
                for child in lun_item.iterdir():
                    if child.is_symlink():
                        resolved = str(child.resolve())
                        if "/core/fileio_" in resolved:
                            reasons.append("fileio 后端")
        if reasons:
            found.append({"iqn": iqn, "reason": " / ".join(sorted(set(reasons)))})
    return found


def check_official_iscsi_conflict() -> Dict[str, Any]:
    """Detect fnOS official trim.iscsi installation, runtime state, and live targets.

    Returns 3-state classification:
      - 'blocked': official service active/enabled (not neutralized) OR official targets present
      - 'installed_inactive': official package installed, currently stopped & no official targets
      - 'clean': official package not installed and no official targets
    """
    unit_file = Path("/etc/systemd/system/iscsimgr_service.service")
    override_file = Path("/etc/systemd/system/iscsimgr_service.service.d/override.conf")
    installed = unit_file.exists() or Path("/usr/local/apps/@appcenter/trim.iscsi").exists()

    active = False
    enabled = False
    neutralized = False
    if override_file.exists():
        try:
            txt = override_file.read_text(encoding="utf-8", errors="ignore")
            if "/bin/true" in txt:
                neutralized = True
        except OSError:
            pass

    if installed:
        r1 = subprocess.run(
            ["systemctl", "is-active", "iscsimgr_service"],
            capture_output=True,
            text=True,
            check=False,
        )
        active = r1.stdout.strip() == "active"
        r2 = subprocess.run(
            ["systemctl", "is-enabled", "iscsimgr_service"],
            capture_output=True,
            text=True,
            check=False,
        )
        enabled = r2.stdout.strip() == "enabled"

    proc_running = False
    try:
        ps = subprocess.run(
            ["pgrep", "-f", "/trim.iscsi/server/iscsimgr_service"],
            capture_output=True,
            check=False,
        )
        proc_running = ps.returncode == 0
    except OSError:
        pass

    official_targets = detect_official_targets()
    service_conflict = bool(
        proc_running or (active and not neutralized) or (enabled and not neutralized)
    )
    blocked = service_conflict or len(official_targets) > 0

    if blocked:
        state = "blocked"
    elif installed:
        state = "installed_inactive"
    else:
        state = "clean"

    return {
        "state": state,
        "official_installed": installed,
        "official_active": active,
        "official_enabled": enabled,
        "official_process_running": proc_running,
        "neutralized": neutralized,
        "official_targets": official_targets,
        "conflict": blocked,
    }


def _write_text(path: Path, value: str) -> None:
    try:
        path.write_text(str(value), encoding="utf-8")
    except OSError as exc:
        raise LIOError(f"写入内核配置失败 {path}: {exc}") from exc


def _read_text(path: Path, default: str = "") -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        return default


def sanitize_backstore_name(zvol_name: str) -> str:
    short = zvol_name.split("/")[-1]
    clean = re.sub(r"[^a-zA-Z0-9._-]", "_", short)
    if not clean or not clean[0].isalnum():
        clean = "zvol_" + clean
    return clean[:48]


def get_local_ips() -> List[str]:
    ips: List[str] = []
    try:
        out = subprocess.run(
            ["ip", "-4", "-o", "addr", "show", "scope", "global"],
            capture_output=True,
            text=True,
            check=False,
        ).stdout
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 4:
                iface = parts[1]
                ip = parts[3].split("/")[0]
                if iface.startswith(("docker", "br-", "veth", "virbr", "tailscale")):
                    continue
                if ip not in ips:
                    ips.append(ip)
    except OSError:
        pass
    if not ips:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ips.append(s.getsockname()[0])
            s.close()
        except OSError:
            pass
    return ips


def parse_live_targets() -> List[Dict[str, Any]]:
    """Inspect /sys/kernel/config/target/iscsi to return all live targets & active sessions."""
    if not ISCSI_ROOT.exists():
        return []
    results: List[Dict[str, Any]] = []
    try:
        entries = sorted(ISCSI_ROOT.iterdir(), key=lambda p: p.name)
    except OSError:
        return []

    for entry in entries:
        if not entry.is_dir() or not entry.name.startswith("iqn."):
            continue
        iqn = entry.name
        tpg = entry / "tpgt_1"
        if not tpg.is_dir():
            continue

        enabled = _read_text(tpg / "enable") == "1"
        attrib_dir = tpg / "attrib"
        auth = _read_text(attrib_dir / "authentication") == "1"
        gen_acls = _read_text(attrib_dir / "generate_node_acls") == "1"
        demo_ro = _read_text(attrib_dir / "demo_mode_write_protect") == "1"

        # Portals
        portals: List[str] = []
        np_dir = tpg / "np"
        if np_dir.is_dir():
            for np_item in sorted(np_dir.iterdir(), key=lambda p: p.name):
                if np_item.is_dir():
                    portals.append(np_item.name)

        # LUNs -> resolve backstore and udev_path
        luns: List[Dict[str, Any]] = []
        lun_root = tpg / "lun"
        if lun_root.is_dir():
            for lun_item in sorted(lun_root.iterdir(), key=lambda p: p.name):
                if not lun_item.is_dir() or not lun_item.name.startswith("lun_"):
                    continue
                bs_name = ""
                dev_path = ""
                vpd_serial = ""
                write_cache = False
                for child in lun_item.iterdir():
                    if child.is_symlink():
                        target_bs = child.resolve()
                        bs_name = target_bs.name
                        dev_path = _read_text(target_bs / "udev_path")
                        if not dev_path:
                            m_udev = re.search(
                                r"UDEV PATH:\s*(\S+)", _read_text(target_bs / "info")
                            )
                            if m_udev:
                                dev_path = m_udev.group(1).strip()
                        vpd_raw = _read_text(target_bs / "wwn" / "vpd_unit_serial")
                        if ":" in vpd_raw:
                            vpd_serial = vpd_raw.split(":", 1)[1].strip()
                        else:
                            vpd_serial = vpd_raw
                        write_cache = _read_text(target_bs / "attrib" / "emulate_write_cache") == "1"
                        break
                luns.append(
                    {
                        "lun_id": lun_item.name,
                        "backstore": bs_name,
                        "dev_path": dev_path,
                        "vpd_serial": vpd_serial,
                        "emulate_write_cache": write_cache,
                    }
                )

        # ACLs & active sessions
        acls: List[Dict[str, Any]] = []
        sessions: List[Dict[str, Any]] = []
        acls_dir = tpg / "acls"
        if acls_dir.is_dir():
            for acl_item in sorted(acls_dir.iterdir(), key=lambda p: p.name):
                if not acl_item.is_dir():
                    continue
                init_iqn = acl_item.name
                acl_auth = _read_text(acl_item / "attrib" / "authentication") == "1"
                acl_user = _read_text(acl_item / "auth" / "userid")
                info_txt = _read_text(acl_item / "info")
                sess_list = _parse_acl_info_sessions(init_iqn, info_txt)
                sessions.extend(sess_list)
                acls.append(
                    {
                        "initiator_iqn": init_iqn,
                        "authentication": acl_auth,
                        "chap_user": acl_user,
                        "connected": len(sess_list) > 0,
                    }
                )

        # Dynamic sessions (when generate_node_acls=1 without explicit ACL)
        # Kernel format: "IQN=iqn.1991-05.com.microsoft:pc,IP=192.0.2.10,CID=1"
        dyn_txt = _read_text(tpg / "dynamic_sessions")
        if dyn_txt:
            for line in dyn_txt.splitlines():
                line = line.strip()
                if not line:
                    continue
                m_iqn = re.search(r"IQN=([^,\s]+)", line)
                m_ip = re.search(r"IP=([^,\s]+)", line)
                dyn_iqn = m_iqn.group(1) if m_iqn else line
                dyn_ip = m_ip.group(1) if m_ip else "未知IP"
                if not any(
                    s["initiator_iqn"] == dyn_iqn and s["client_ip"] == dyn_ip
                    for s in sessions
                ):
                    sessions.append(
                        {
                            "initiator_iqn": dyn_iqn,
                            "client_ip": dyn_ip,
                            "state": "LOGGED_IN",
                            "dynamic": True,
                        }
                    )

        results.append(
            {
                "iqn": iqn,
                "live": True,
                "enabled": enabled,
                "authentication": auth,
                "allow_all": gen_acls,
                "demo_read_only": demo_ro,
                "portals": portals,
                "luns": luns,
                "acls": acls,
                "sessions": sessions,
                "active_session_count": len(sessions),
            }
        )
    return results


def _parse_acl_info_sessions(initiator_iqn: str, info_txt: str) -> List[Dict[str, Any]]:
    sessions: List[Dict[str, Any]] = []
    if not info_txt or "No active iSCSI Session" in info_txt:
        return sessions
    if "TARG_SESS_STATE_LOGGED_IN" not in info_txt and "TARG_CONN_STATE_LOGGED_IN" not in info_txt:
        return sessions
    ips = re.findall(r"Address\s+([0-9a-fA-F:.]+)\s+TCP", info_txt)
    if not ips:
        ips = ["unknown"]
    for ip in ips:
        sessions.append(
            {
                "initiator_iqn": initiator_iqn,
                "client_ip": ip,
                "state": "LOGGED_IN",
                "dynamic": False,
            }
        )
    return sessions


def apply_target(cfg: Dict[str, Any], wait_dev_sec: int = 10) -> Dict[str, Any]:
    """Idempotently create/update a LIO iSCSI target from a config dictionary."""
    ensure_kernel_ready()

    iqn = (cfg.get("iqn") or "").strip().lower()
    if not IQN_RE.match(iqn):
        raise LIOError(f"无效的 IQN 格式: {iqn}（示例：iqn.2026-12.local.fnos:models）")

    zvol = (cfg.get("zvol") or "").strip()
    dev_path = f"/dev/zvol/{zvol}"
    for _ in range(max(1, wait_dev_sec)):
        if os.path.exists(dev_path):
            break
        time.sleep(1)
    if not os.path.exists(dev_path):
        raise LIOError(f"块设备尚未就绪: {dev_path}")

    bs_name = (cfg.get("backstore") or sanitize_backstore_name(zvol)).strip()
    if not BACKSTORE_RE.match(bs_name):
        raise LIOError(f"无效的后端名称: {bs_name}")

    port = int(cfg.get("port") or 3260)
    if port < 1 or port > 65535:
        raise LIOError(f"端口超出范围: {port}")

    wwn_serial = (cfg.get("wwn_serial") or str(uuid.uuid4())).strip()
    allow_all = bool(cfg.get("allow_all", False))
    read_only = bool(cfg.get("read_only", False))
    emulate_wc = bool(cfg.get("emulate_write_cache", False))
    chap_enabled = bool(cfg.get("chap_enabled", False))
    chap_user = (cfg.get("chap_user") or "").strip()
    chap_pass = (cfg.get("chap_password") or "").strip()
    acls = [a.strip().lower() for a in cfg.get("acls", []) if a and a.strip()]

    if chap_enabled and (not chap_user or len(chap_pass) < 12):
        raise LIOError("启用 CHAP 认证时，用户名不能为空且密码长度至少 12 位（Windows Initiator 要求）")
    if not allow_all and not acls:
        raise LIOError("关闭“允许任意客户端”时，请至少填写一个允许的 Initiator IQN")

    # 1. Backstore (iblock_0/<bs_name>)
    bs_dir = IBLOCK_ROOT / bs_name
    if not bs_dir.exists():
        bs_dir.mkdir(parents=True, exist_ok=True)
        _write_text(bs_dir / "control", f"udev_path={dev_path}")
        try:
            _write_text(bs_dir / "udev_path", dev_path)
        except LIOError:
            pass
        try:
            _write_text(bs_dir / "wwn" / "vpd_unit_serial", wwn_serial)
        except LIOError:
            pass
        try:
            _write_text(bs_dir / "attrib" / "emulate_write_cache", "1" if emulate_wc else "0")
        except LIOError:
            pass
        _write_text(bs_dir / "enable", "1")
    else:
        existing_dev = _read_text(bs_dir / "udev_path")
        if not existing_dev:
            m_udev = re.search(r"UDEV PATH:\s*(\S+)", _read_text(bs_dir / "info"))
            if m_udev:
                existing_dev = m_udev.group(1).strip()
        if existing_dev and os.path.realpath(existing_dev) != os.path.realpath(dev_path):
            raise LIOError(f"后端名称 {bs_name} 已被其他设备占用 ({existing_dev})")
        if _read_text(bs_dir / "enable") != "1":
            _write_text(bs_dir / "control", f"udev_path={dev_path}")
            try:
                _write_text(bs_dir / "udev_path", dev_path)
            except LIOError:
                pass
            _write_text(bs_dir / "enable", "1")

    # 2. Target & TPG1
    tpg = ISCSI_ROOT / iqn / "tpgt_1"
    tpg.mkdir(parents=True, exist_ok=True)

    # Set attributes BEFORE LUN/enable
    _write_text(tpg / "attrib" / "authentication", "1" if chap_enabled else "0")
    _write_text(tpg / "attrib" / "generate_node_acls", "1" if allow_all else "0")
    _write_text(tpg / "attrib" / "demo_mode_write_protect", "1" if read_only else "0")
    _write_text(tpg / "attrib" / "prod_mode_write_protect", "1" if read_only else "0")
    _write_text(tpg / "attrib" / "cache_dynamic_acls", "1")
    _write_text(tpg / "attrib" / "demo_mode_discovery", "1")

    # 3. Network Portal
    np_dir = tpg / "np"
    existing_nps = [p.name for p in np_dir.iterdir() if p.is_dir()] if np_dir.is_dir() else []
    wanted_np_v6 = f"[::0]:{port}"
    wanted_np_v4 = f"0.0.0.0:{port}"
    if wanted_np_v6 not in existing_nps and wanted_np_v4 not in existing_nps:
        try:
            (np_dir / wanted_np_v6).mkdir(exist_ok=True)
        except OSError:
            (np_dir / wanted_np_v4).mkdir(exist_ok=True)

    # 4. LUN 0
    lun0 = tpg / "lun" / "lun_0"
    lun0.mkdir(parents=True, exist_ok=True)
    has_link = any(c.is_symlink() for c in lun0.iterdir())
    if not has_link:
        os.symlink(str(bs_dir), str(lun0 / f"zvol_{bs_name}"))

    # 5. Explicit ACLs
    acls_dir = tpg / "acls"
    existing_acls = {p.name for p in acls_dir.iterdir() if p.is_dir()} if acls_dir.is_dir() else set()
    for init_iqn in acls:
        acl_dir = acls_dir / init_iqn
        acl_dir.mkdir(parents=True, exist_ok=True)
        _write_text(acl_dir / "attrib" / "authentication", "1" if chap_enabled else "0")
        if chap_enabled:
            _write_text(acl_dir / "auth" / "userid", chap_user)
            _write_text(acl_dir / "auth" / "password", chap_pass)
        acl_lun0 = acl_dir / "lun_0"
        acl_lun0.mkdir(parents=True, exist_ok=True)
        if not any(c.is_symlink() for c in acl_lun0.iterdir()):
            os.symlink(str(lun0), str(acl_lun0 / "mapped_0"))
        try:
            _write_text(acl_lun0 / "write_protect", "1" if read_only else "0")
        except LIOError:
            pass

    # Remove stale explicit ACLs that were removed from config (only if not logged in)
    for stale in existing_acls - set(acls):
        stale_dir = acls_dir / stale
        if _parse_acl_info_sessions(stale, _read_text(stale_dir / "info")):
            continue
        _remove_acl_dir(stale_dir)

    # 6. Enable TPG
    _write_text(tpg / "enable", "1")

    cfg["iqn"] = iqn
    cfg["backstore"] = bs_name
    cfg["wwn_serial"] = wwn_serial
    cfg["port"] = port
    cfg["allow_all"] = allow_all
    cfg["read_only"] = read_only
    cfg["emulate_write_cache"] = emulate_wc
    cfg["chap_enabled"] = chap_enabled
    cfg["chap_user"] = chap_user
    cfg["chap_password"] = chap_pass
    cfg["acls"] = acls
    cfg["enabled"] = True
    return cfg


def teardown_target(iqn: str, force: bool = False) -> None:
    """Safely remove a LIO iSCSI target and its unused iblock backstore."""
    tgt_dir = ISCSI_ROOT / iqn
    if not tgt_dir.exists():
        return

    # Safety guard: check active sessions first!
    live_list = [t for t in parse_live_targets() if t["iqn"] == iqn]
    if live_list and live_list[0]["active_session_count"] > 0 and not force:
        clients = ", ".join(
            f"{s['initiator_iqn']} ({s['client_ip']})" for s in live_list[0]["sessions"]
        )
        raise LIOError(
            f"当前仍有活跃客户端连接（{clients}）！请先在客户端断开 iSCSI 再操作，避免文件系统损坏。"
        )

    tpg = tgt_dir / "tpgt_1"
    backstores_to_check: List[Path] = []

    if tpg.exists():
        try:
            _write_text(tpg / "enable", "0")
        except LIOError:
            pass

        # Remove ACLs
        acls_dir = tpg / "acls"
        if acls_dir.is_dir():
            for acl_item in list(acls_dir.iterdir()):
                if acl_item.is_dir():
                    _remove_acl_dir(acl_item)

        # Remove LUNs
        lun_root = tpg / "lun"
        if lun_root.is_dir():
            for lun_item in list(lun_root.iterdir()):
                if not lun_item.is_dir():
                    continue
                for child in list(lun_item.iterdir()):
                    if child.is_symlink():
                        backstores_to_check.append(child.resolve())
                        child.unlink()
                try:
                    lun_item.rmdir()
                except OSError:
                    pass

        # Remove portals
        np_dir = tpg / "np"
        if np_dir.is_dir():
            for np_item in list(np_dir.iterdir()):
                if np_item.is_dir():
                    try:
                        np_item.rmdir()
                    except OSError:
                        pass

        try:
            tpg.rmdir()
        except OSError as exc:
            raise LIOError(f"移除 TPG 失败（可能仍有残留连接）: {exc}") from exc

    try:
        tgt_dir.rmdir()
    except OSError as exc:
        raise LIOError(f"移除 Target 失败: {exc}") from exc

    # Clean up unreferenced iblock backstore
    still_referenced = set()
    for lt in parse_live_targets():
        for lun in lt.get("luns", []):
            if lun.get("backstore"):
                still_referenced.add(lun["backstore"])
    for bs in backstores_to_check:
        if bs.exists() and bs.parent == IBLOCK_ROOT and bs.name not in still_referenced:
            try:
                bs.rmdir()
            except OSError:
                pass


def _remove_acl_dir(acl_dir: Path) -> None:
    for item in list(acl_dir.iterdir()):
        if item.is_dir() and item.name.startswith("lun_"):
            for child in list(item.iterdir()):
                if child.is_symlink():
                    child.unlink()
            try:
                item.rmdir()
            except OSError:
                pass
    try:
        acl_dir.rmdir()
    except OSError:
        pass


def restore_all_targets(
    targets: List[Dict[str, Any]],
    wait_dev_sec: int = 30,
    boot_mode: bool = False,
) -> List[Dict[str, Any]]:
    """Restore targets from saved configuration.

    When boot_mode=True, only targets with both enabled=True and auto_start=True
    are automatically exported; targets set to manual mount stay offline until
    explicitly enabled by the user.
    """
    report = []
    for cfg in targets:
        if not cfg.get("enabled", True):
            report.append({"iqn": cfg.get("iqn"), "status": "skipped_disabled"})
            continue
        if boot_mode and not cfg.get("auto_start", True):
            report.append({"iqn": cfg.get("iqn"), "status": "skipped_manual"})
            continue
        try:
            apply_target(cfg, wait_dev_sec=wait_dev_sec)
            report.append({"iqn": cfg.get("iqn"), "status": "ok"})
        except Exception as exc:
            report.append({"iqn": cfg.get("iqn"), "status": "error", "error": str(exc)})
    return report
