#!/usr/bin/env python3
"""Privileged local-only ZFS & LIO worker (root, ZERO TCP/network ports).

Listens strictly on a private Unix Domain Socket (0660 root:nogroup) and executes
a fixed allowlist of ZFS zvol and Linux LIO configfs operations on behalf of the
unprivileged web_server.py frontend.
"""

import argparse
import datetime
import grp
import json
import logging
import os
import signal
import socket
import socketserver
import sys
import threading
from pathlib import Path
from typing import Any, Dict, List

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import lio_mgr
import zfs_mgr
from config_store import ConfigStore

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [worker][%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
LOG = logging.getLogger("zfs-iscsi-worker")

MAX_LINE_BYTES = 1024 * 1024  # 1 MiB


def build_overview(store: ConfigStore) -> Dict[str, Any]:
    pools = zfs_mgr.list_pools()
    zvols = zfs_mgr.list_zvols()
    live_targets = lio_mgr.parse_live_targets()
    saved_targets = store.get_targets()

    live_map = {t["iqn"]: t for t in live_targets}
    saved_map = {t["iqn"]: t for t in saved_targets}

    zvol_by_dev = {}
    for z in zvols:
        zvol_by_dev[z["dev_path"]] = z
        if z["real_dev"]:
            zvol_by_dev[z["real_dev"]] = z

    merged_targets: List[Dict[str, Any]] = []
    for cfg in saved_targets:
        iqn = cfg["iqn"]
        live = live_map.get(iqn)
        merged_targets.append(
            {
                "iqn": iqn,
                "managed": True,
                "zvol": cfg.get("zvol", ""),
                "backstore": cfg.get("backstore", ""),
                "wwn_serial": cfg.get("wwn_serial", ""),
                "port": cfg.get("port", 3260),
                "allow_all": cfg.get("allow_all", False),
                "read_only": cfg.get("read_only", False),
                "emulate_write_cache": cfg.get("emulate_write_cache", False),
                "chap_enabled": cfg.get("chap_enabled", False),
                "chap_user": cfg.get("chap_user", ""),
                "acls": cfg.get("acls", []),
                "auto_start": cfg.get("auto_start", True),
                "configured_enabled": cfg.get("enabled", True),
                "live": bool(live and live.get("enabled")),
                "portals": live.get("portals", []) if live else [],
                "luns": live.get("luns", []) if live else [],
                "sessions": live.get("sessions", []) if live else [],
                "active_session_count": live.get("active_session_count", 0) if live else 0,
            }
        )

    for iqn, live in live_map.items():
        if iqn in saved_map:
            continue
        dev_path = live["luns"][0]["dev_path"] if live.get("luns") else ""
        bs_name = live["luns"][0]["backstore"] if live.get("luns") else ""
        vpd = live["luns"][0]["vpd_serial"] if live.get("luns") else ""
        wc = live["luns"][0]["emulate_write_cache"] if live.get("luns") else False
        z_match = zvol_by_dev.get(dev_path) or (
            zvol_by_dev.get(os.path.realpath(dev_path))
            if dev_path and os.path.exists(dev_path)
            else None
        )
        zvol_name = z_match["name"] if z_match else ""
        if not zvol_name and dev_path.startswith("/dev/zvol/"):
            zvol_name = dev_path[len("/dev/zvol/") :]
        port = 3260
        if live.get("portals"):
            try:
                port = int(live["portals"][0].rsplit(":", 1)[-1])
            except ValueError:
                pass
        merged_targets.append(
            {
                "iqn": iqn,
                "managed": False,
                "zvol": zvol_name,
                "backstore": bs_name,
                "wwn_serial": vpd,
                "port": port,
                "allow_all": live.get("allow_all", False),
                "read_only": live.get("demo_read_only", False),
                "emulate_write_cache": wc,
                "chap_enabled": live.get("authentication", False),
                "chap_user": "",
                "acls": [a["initiator_iqn"] for a in live.get("acls", [])],
                "auto_start": True,
                "configured_enabled": live.get("enabled", False),
                "live": bool(live.get("enabled")),
                "portals": live.get("portals", []),
                "luns": live.get("luns", []),
                "sessions": live.get("sessions", []),
                "active_session_count": live.get("active_session_count", 0),
            }
        )

    exported_zvols: Dict[str, List[str]] = {}
    for t in merged_targets:
        if t["zvol"]:
            exported_zvols.setdefault(t["zvol"], []).append(t["iqn"])
    for z in zvols:
        z["exported_by"] = exported_zvols.get(z["name"], [])

    now_ym = datetime.datetime.now().strftime("%Y-%m")
    return {
        "hostname": socket.gethostname(),
        "worker_privileged": os.geteuid() == 0,
        "zfs_available": zfs_mgr.zfs_available(),
        "local_ips": lio_mgr.get_local_ips(),
        "default_iqn_prefix": f"iqn.{now_ym}.local.zfs:",
        "official_iscsi": lio_mgr.check_official_iscsi_conflict(),
        "arc": zfs_mgr.get_arc_stats(),
        "presets": zfs_mgr.PRESETS,
        "pools": pools,
        "zvols": zvols,
        "targets": merged_targets,
        "boot_auto_restore": store.get_boot_auto_restore(),
        "onboarding_done": store.get_onboarding_done(),
    }


def _assert_not_official_blocked() -> None:
    off = lio_mgr.check_official_iscsi_conflict()
    if off["state"] != "blocked":
        return
    reasons = []
    if off["official_process_running"] or (off["official_active"] and not off["neutralized"]):
        reasons.append("官方 iSCSI 服务 (iscsimgr_service) 正在运行")
    elif off["official_enabled"] and not off["neutralized"]:
        reasons.append("官方 iSCSI 服务已设为开机自启")
    if off["official_targets"]:
        iqns = ", ".join(x["iqn"] for x in off["official_targets"])
        reasons.append(f"检测到官方托管的 Target ({iqns})")
    detail = "；".join(reasons) or "存在官方 iSCSI 冲突"
    raise ConflictError(
        f"已进入安全锁定模式，拒绝修改 Target：{detail}。本工具不可与官方 iSCSI 共存，请先处理冲突（如另有 ext4/btrfs 阵列使用官方 iSCSI，请勿使用本工具）。"
    )


class ConflictError(RuntimeError):
    pass


def dispatch_rpc(store: ConfigStore, action: str, params: Dict[str, Any]) -> Dict[str, Any]:
    """Strict allowlist RPC dispatcher."""
    if action == "overview":
        return {"ok": True, "data": build_overview(store)}

    if action == "list_snapshots":
        ds = str(params.get("dataset") or "")
        return {"ok": True, "data": zfs_mgr.list_snapshots(ds)}

    if action == "export_backup":
        return {"ok": True, "data": store.export_backup(socket.gethostname())}

    if action == "set_boot_policy":
        enabled = bool(params.get("boot_auto_restore", True))
        store.set_boot_auto_restore(enabled)
        return {"ok": True, "boot_auto_restore": enabled}

    if action == "set_onboarding":
        done = bool(params.get("done", True))
        store.set_onboarding_done(done)
        return {"ok": True, "onboarding_done": done}

    if action == "import_backup":
        raw_cfg = params.get("config")
        if not isinstance(raw_cfg, dict) or not isinstance(raw_cfg.get("targets"), list):
            raise ValueError("备份文件格式无效：缺少 targets 列表")
        mode = str(params.get("mode") or "merge")
        if mode not in ("merge", "replace"):
            raise ValueError("导入模式仅支持 merge 或 replace")
        cleaned = []
        for item in raw_cfg["targets"]:
            if not isinstance(item, dict):
                continue
            iqn = str(item.get("iqn") or "").strip().lower()
            zvol = str(item.get("zvol") or "").strip()
            if not lio_mgr.IQN_RE.match(iqn) or not zvol:
                raise ValueError(f"备份中包含无效的 Target 条目: {iqn or '(空IQN)'}")
            cleaned.append(
                {
                    "iqn": iqn,
                    "zvol": zvol,
                    "backstore": str(item.get("backstore") or lio_mgr.sanitize_backstore_name(zvol)),
                    "wwn_serial": str(item.get("wwn_serial") or ""),
                    "port": int(item.get("port") or 3260),
                    "allow_all": bool(item.get("allow_all", False)),
                    "read_only": bool(item.get("read_only", False)),
                    "emulate_write_cache": bool(item.get("emulate_write_cache", False)),
                    "chap_enabled": bool(item.get("chap_enabled", False)),
                    "chap_user": str(item.get("chap_user") or ""),
                    "chap_password": str(item.get("chap_password") or ""),
                    "acls": [str(a).strip().lower() for a in item.get("acls", []) if str(a).strip()],
                    "auto_start": bool(item.get("auto_start", True)),
                    "enabled": bool(item.get("enabled", True)),
                }
            )
        boot_auto = raw_cfg.get("boot_auto_restore")
        if boot_auto is not None:
            boot_auto = bool(boot_auto)
        count = store.import_backup(cleaned, boot_auto_restore=boot_auto, replace=(mode == "replace"))
        existing_zvols = {z["name"] for z in zfs_mgr.list_zvols()}
        missing_zvols = [t["zvol"] for t in cleaned if t["zvol"] not in existing_zvols]
        return {"ok": True, "imported_count": count, "missing_zvols": missing_zvols}

    # Privileged write actions require root worker
    if os.geteuid() != 0:
        raise PermissionError("后台特权执行进程未以 root 运行，无法执行 ZFS / LIO 写操作")

    if action == "create_zvol":
        preset_key = params.get("preset")
        preset = zfs_mgr.PRESETS.get(preset_key, {}) if preset_key else {}
        zvol = zfs_mgr.create_zvol(
            pool=str(params.get("pool") or ""),
            name=str(params.get("name") or ""),
            size_gb=int(params.get("size_gb") or 0),
            volblocksize=str(params.get("volblocksize") or preset.get("volblocksize", "128K")),
            compression=str(params.get("compression") or preset.get("compression", "off")),
            primarycache=str(params.get("primarycache") or preset.get("primarycache", "metadata")),
            logbias=str(params.get("logbias") or preset.get("logbias", "throughput")),
            sync=str(params.get("sync") or preset.get("sync", "standard")),
            thin=bool(params.get("thin", preset.get("thin", False))),
        )
        return {"ok": True, "data": zvol}

    if action == "resize_zvol":
        zvol = zfs_mgr.resize_zvol(
            full_name=str(params.get("name") or ""),
            new_size_gb=int(params.get("new_size_gb") or 0),
        )
        return {"ok": True, "data": zvol}

    if action == "update_zvol_props":
        zvol = zfs_mgr.update_zvol_props(
            full_name=str(params.get("name") or ""),
            compression=params.get("compression"),
            primarycache=params.get("primarycache"),
            logbias=params.get("logbias"),
            sync=params.get("sync"),
        )
        return {"ok": True, "data": zvol}

    if action == "destroy_zvol":
        name = str(params.get("name") or "")
        recursive = bool(params.get("recursive", False))
        ov = build_overview(store)
        for t in ov["targets"]:
            if t["zvol"] == name:
                raise ValueError(
                    f"该 zvol 正被 iSCSI Target ({t['iqn']}) 引用，请先删除对应 Target 再销毁卷"
                )
        zfs_mgr.destroy_zvol(name, recursive=recursive)
        return {"ok": True}

    if action in ("upsert_target", "adopt_target", "toggle_target", "delete_target", "restore_targets"):
        _assert_not_official_blocked()

    if action == "upsert_target":
        iqn = str(params.get("iqn") or "").strip().lower()
        existing = store.get_target(iqn) or {}
        cfg = {
            "iqn": iqn,
            "zvol": str(params.get("zvol") or existing.get("zvol") or "").strip(),
            "backstore": str(
                params.get("backstore")
                or existing.get("backstore")
                or lio_mgr.sanitize_backstore_name(str(params.get("zvol") or ""))
            ),
            "wwn_serial": str(existing.get("wwn_serial") or params.get("wwn_serial") or ""),
            "port": int(params.get("port") or existing.get("port") or 3260),
            "allow_all": bool(params.get("allow_all", existing.get("allow_all", False))),
            "read_only": bool(params.get("read_only", existing.get("read_only", False))),
            "emulate_write_cache": bool(
                params.get("emulate_write_cache", existing.get("emulate_write_cache", False))
            ),
            "chap_enabled": bool(params.get("chap_enabled", existing.get("chap_enabled", False))),
            "chap_user": str(params.get("chap_user", existing.get("chap_user", ""))),
            "chap_password": str(
                params.get("chap_password")
                if params.get("chap_password") not in (None, "")
                else existing.get("chap_password", "")
            ),
            "acls": params.get("acls", existing.get("acls", [])),
            "auto_start": bool(params.get("auto_start", existing.get("auto_start", True))),
            "enabled": True,
        }
        applied = lio_mgr.apply_target(cfg, wait_dev_sec=5)
        applied["auto_start"] = cfg["auto_start"]
        store.upsert_target(applied)
        return {"ok": True, "data": applied}

    if action == "adopt_target":
        iqn = str(params.get("iqn") or "").strip().lower()
        ov = build_overview(store)
        match = next((t for t in ov["targets"] if t["iqn"] == iqn), None)
        if not match:
            raise ValueError(f"未找到在线 Target: {iqn}")
        if not match["zvol"]:
            raise ValueError("该 Target 未绑定到 ZFS zvol，无法接管")
        cfg = {
            "iqn": match["iqn"],
            "zvol": match["zvol"],
            "backstore": match["backstore"] or lio_mgr.sanitize_backstore_name(match["zvol"]),
            "wwn_serial": match["wwn_serial"],
            "port": match["port"] or 3260,
            "allow_all": match["allow_all"],
            "read_only": match["read_only"],
            "emulate_write_cache": match["emulate_write_cache"],
            "chap_enabled": match["chap_enabled"],
            "chap_user": match["chap_user"],
            "chap_password": "",
            "acls": match["acls"],
            "auto_start": True,
            "enabled": True,
        }
        store.upsert_target(cfg)
        return {"ok": True, "data": cfg}

    if action == "toggle_target":
        iqn = str(params.get("iqn") or "").strip().lower()
        enable = bool(params.get("enable"))
        force = bool(params.get("force", False))
        cfg = store.get_target(iqn)
        if not cfg:
            raise ValueError(f"配置中未找到 Target: {iqn}（如为外部创建的 Target，请先点“一键接管”）")
        if enable:
            applied = lio_mgr.apply_target(cfg, wait_dev_sec=5)
            applied["auto_start"] = cfg.get("auto_start", True)
            applied["enabled"] = True
            store.upsert_target(applied)
        else:
            lio_mgr.teardown_target(iqn, force=force)
            cfg["enabled"] = False
            store.upsert_target(cfg)
        return {"ok": True}

    if action == "delete_target":
        iqn = str(params.get("iqn") or "").strip().lower()
        force = bool(params.get("force", False))
        lio_mgr.teardown_target(iqn, force=force)
        store.remove_target(iqn)
        return {"ok": True}

    if action == "restore_targets":
        include_disabled = bool(params.get("include_disabled", False))
        targets = store.get_targets()
        if include_disabled:
            for t in targets:
                t["enabled"] = True
                store.upsert_target(t)
        report = lio_mgr.restore_all_targets(targets, wait_dev_sec=5, boot_mode=False)
        return {"ok": True, "data": report}

    raise ValueError(f"未知操作: {action}")


class ThreadedUnixRPCServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


def make_rpc_handler(store: ConfigStore):
    class RPCHandler(socketserver.StreamRequestHandler):
        def handle(self) -> None:
            raw = self.rfile.readline(MAX_LINE_BYTES)
            if not raw:
                return
            try:
                req = json.loads(raw.decode("utf-8"))
                action = str(req.get("action") or "")
                params = req.get("params") or {}
                if not isinstance(params, dict):
                    raise ValueError("参数必须为对象")
                resp = dispatch_rpc(store, action, params)
                status = 200
            except ConflictError as exc:
                resp = {"ok": False, "error": str(exc)}
                status = 409
            except (zfs_mgr.ZFSError, lio_mgr.LIOError, ValueError, PermissionError) as exc:
                resp = {"ok": False, "error": str(exc)}
                status = 400
            except Exception as exc:
                LOG.exception("RPC failed")
                resp = {"ok": False, "error": f"后台执行错误: {exc}"}
                status = 500

            out = json.dumps({"status": status, "body": resp}, ensure_ascii=False).encode("utf-8") + b"\n"
            self.wfile.write(out)
            self.wfile.flush()

    return RPCHandler


def main() -> int:
    parser = argparse.ArgumentParser(description="ZFS iSCSI Manager Privileged Local Worker")
    parser.add_argument(
        "--socket",
        default=os.environ.get("WORKER_SOCKET", "/tmp/zfs-iscsi-worker.sock"),
        help="Private Unix socket path (no TCP port)",
    )
    parser.add_argument(
        "--config",
        default=os.environ.get("CONFIG_PATH", "/tmp/zfs-iscsi-config.json"),
    )
    parser.add_argument("--socket-group", default=os.environ.get("WORKER_SOCKET_GROUP", "nogroup"))
    parser.add_argument("--no-restore", action="store_true")
    args = parser.parse_args()

    store = ConfigStore(args.config)
    sock_path = Path(args.socket)
    sock_path.parent.mkdir(parents=True, exist_ok=True)
    if sock_path.exists():
        sock_path.unlink()

    if not args.no_restore and os.geteuid() == 0:
        def _bg_restore() -> None:
            off = lio_mgr.check_official_iscsi_conflict()
            if off["state"] == "blocked":
                LOG.warning("Official iSCSI conflict detected on startup; skipping boot restore.")
                return
            if not store.get_boot_auto_restore():
                LOG.info("Boot policy is manual-mount; skipping automatic Target export on startup.")
                return
            targets = store.get_targets()
            if targets:
                LOG.info("Restoring eligible saved iSCSI target(s) in background...")
                report = lio_mgr.restore_all_targets(targets, wait_dev_sec=30, boot_mode=True)
                LOG.info("Boot restore finished: %s", json.dumps(report, ensure_ascii=False))
        threading.Thread(target=_bg_restore, daemon=True).start()

    srv = ThreadedUnixRPCServer(str(sock_path), make_rpc_handler(store))

    # Restrict worker.sock to root:<socket_group> 0660 so ONLY the unprivileged web process can talk to it
    try:
        gid = grp.getgrnam(args.socket_group).gr_gid
        if os.geteuid() == 0:
            os.chown(sock_path, 0, gid)
            os.chown(sock_path.parent, 0, gid)
            os.chmod(sock_path.parent, 0o750)
        os.chmod(sock_path, 0o660)
    except (KeyError, OSError) as exc:
        LOG.warning("Could not adjust socket group ownership (%s): %s", args.socket_group, exc)

    def _handle_sig(signum: int, _frame: Any) -> None:
        LOG.info("Worker received signal %d, shutting down (LIO targets stay intact)...", signum)
        threading.Thread(target=srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    LOG.info("Privileged worker listening on unix:%s (uid=%d, no TCP ports)", sock_path, os.geteuid())
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
        try:
            sock_path.unlink()
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
