#!/usr/bin/env python3
"""HTTP API server & boot restore daemon for fnOS ZFS iSCSI Manager."""

import argparse
import datetime
import json
import logging
import os
import signal
import socket
import sys
import threading
import urllib.parse
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
WWW_DIR = SCRIPT_DIR.parent / "www"
sys.path.insert(0, str(SCRIPT_DIR))

import lio_mgr
import zfs_mgr
from config_store import ConfigStore

COOKIE_NAME = "fnos_zfs_iscsi_sid"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
LOG = logging.getLogger("fnos-zfs-iscsi")


def _build_overview(store: ConfigStore) -> Dict[str, Any]:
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
        item = {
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
        merged_targets.append(item)

    # Also include live unmanaged LIO targets (e.g. manually created prior to installing this app)
    for iqn, live in live_map.items():
        if iqn in saved_map:
            continue
        dev_path = live["luns"][0]["dev_path"] if live.get("luns") else ""
        bs_name = live["luns"][0]["backstore"] if live.get("luns") else ""
        vpd = live["luns"][0]["vpd_serial"] if live.get("luns") else ""
        wc = live["luns"][0]["emulate_write_cache"] if live.get("luns") else False
        z_match = zvol_by_dev.get(dev_path) or (
            zvol_by_dev.get(os.path.realpath(dev_path)) if dev_path and os.path.exists(dev_path) else None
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

    # Annotate which zvols are currently exported by any live or saved target
    exported_zvols: Dict[str, List[str]] = {}
    for t in merged_targets:
        if t["zvol"]:
            exported_zvols.setdefault(t["zvol"], []).append(t["iqn"])
    for z in zvols:
        z["exported_by"] = exported_zvols.get(z["name"], [])

    now_ym = datetime.datetime.now().strftime("%Y-%m")
    return {
        "hostname": socket.gethostname(),
        "is_root": os.geteuid() == 0,
        "zfs_available": zfs_mgr.zfs_available(),
        "local_ips": lio_mgr.get_local_ips(),
        "default_iqn_prefix": f"iqn.{now_ym}.local.fnos:",
        "official_iscsi": lio_mgr.check_official_iscsi_conflict(),
        "arc": zfs_mgr.get_arc_stats(),
        "presets": zfs_mgr.PRESETS,
        "pools": pools,
        "zvols": zvols,
        "targets": merged_targets,
        "auth_enabled": store.has_password(),
        "boot_auto_restore": store.get_boot_auto_restore(),
        "onboarding_done": store.get_onboarding_done(),
    }


def make_handler(store: ConfigStore, www_dir: Path):
    class Handler(BaseHTTPRequestHandler):
        server_version = "fnOS-ZFS-iSCSI/1.0"

        def log_message(self, fmt: str, *args: Any) -> None:
            LOG.info("%s - %s", self.address_string(), fmt % args)

        def _get_session_token(self) -> Optional[str]:
            raw_cookie = self.headers.get("Cookie")
            if not raw_cookie:
                return None
            c = cookies.SimpleCookie()
            try:
                c.load(raw_cookie)
            except cookies.CookieError:
                return None
            morsel = c.get(COOKIE_NAME)
            return morsel.value if morsel else None

        def _is_authenticated(self) -> bool:
            return store.validate_session(self._get_session_token())

        def _send_json(
            self,
            status: int,
            payload: Dict[str, Any],
            extra_headers: Optional[List[Tuple[str, str]]] = None,
        ) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for k, v in extra_headers:
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _send_file(self, path: Path, content_type: str) -> None:
            if not path.is_file():
                self.send_error(404, "Not Found")
                return
            data = path.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(data)

        def _read_json_body(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0:
                return {}
            if length > 1024 * 1024:
                raise ValueError("请求体过大")
            raw = self.rfile.read(length)
            return json.loads(raw.decode("utf-8"))

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            query = urllib.parse.parse_qs(parsed.query)

            if path in ("/", "/index.html"):
                self._send_file(www_dir / "index.html", "text/html; charset=utf-8")
                return
            if path == "/favicon.ico":
                icon_path = SCRIPT_DIR.parent / "ui" / "images" / "icon_64.png"
                if icon_path.is_file():
                    self._send_file(icon_path, "image/png")
                else:
                    self.send_response(204)
                    self.end_headers()
                return
            if path == "/api/health":
                self._send_json(200, {"ok": True})
                return
            if path == "/api/auth/status":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "auth_required": store.has_password(),
                        "authenticated": self._is_authenticated(),
                    },
                )
                return

            if not self._is_authenticated():
                self._send_json(401, {"ok": False, "error": "请先登录管理面板"})
                return

            try:
                if path == "/api/overview":
                    self._send_json(200, {"ok": True, "data": _build_overview(store)})
                    return
                if path == "/api/zvols/snapshots":
                    ds = (query.get("dataset") or [""])[0]
                    snaps = zfs_mgr.list_snapshots(ds)
                    self._send_json(200, {"ok": True, "data": snaps})
                    return
                if path == "/api/config/export":
                    backup = store.export_backup(socket.gethostname())
                    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
                    fname = f"fnos-zfs-iscsi-backup-{stamp}.json"
                    self._send_json(
                        200,
                        backup,
                        [("Content-Disposition", f'attachment; filename="{fname}"')],
                    )
                    return
                self._send_json(404, {"ok": False, "error": "接口不存在"})
            except (zfs_mgr.ZFSError, lio_mgr.LIOError, ValueError) as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            except Exception as exc:
                LOG.exception("GET %s failed", path)
                self._send_json(500, {"ok": False, "error": f"服务器内部错误: {exc}"})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            try:
                body = self._read_json_body()
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": f"JSON 解析失败: {exc}"})
                return

            if path == "/api/auth/login":
                pwd = str(body.get("password") or "")
                if not store.verify_password(pwd):
                    self._send_json(401, {"ok": False, "error": "密码错误"})
                    return
                tok = store.create_session()
                cookie_val = f"{COOKIE_NAME}={tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800"
                self._send_json(200, {"ok": True}, [("Set-Cookie", cookie_val)])
                return

            if path == "/api/auth/logout":
                store.revoke_session(self._get_session_token())
                cookie_val = f"{COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
                self._send_json(200, {"ok": True}, [("Set-Cookie", cookie_val)])
                return

            if not self._is_authenticated():
                self._send_json(401, {"ok": False, "error": "请先登录管理面板"})
                return

            try:
                if path == "/api/auth/password":
                    new_pwd = str(body.get("password") or "").strip()
                    if new_pwd and len(new_pwd) < 6:
                        raise ValueError("管理密码长度至少 6 位（留空则关闭密码保护）")
                    store.set_password(new_pwd)
                    headers = []
                    if new_pwd:
                        tok = store.create_session()
                        headers.append(
                            (
                                "Set-Cookie",
                                f"{COOKIE_NAME}={tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800",
                            )
                        )
                    self._send_json(200, {"ok": True, "auth_enabled": store.has_password()}, headers)
                    return

                if path == "/api/settings/boot":
                    enabled = bool(body.get("boot_auto_restore", True))
                    store.set_boot_auto_restore(enabled)
                    self._send_json(200, {"ok": True, "boot_auto_restore": enabled})
                    return

                if path == "/api/settings/onboarding":
                    done = bool(body.get("done", True))
                    store.set_onboarding_done(done)
                    self._send_json(200, {"ok": True, "onboarding_done": done})
                    return

                if path == "/api/config/import":
                    raw_cfg = body.get("config")
                    if not isinstance(raw_cfg, dict) or not isinstance(raw_cfg.get("targets"), list):
                        raise ValueError("备份文件格式无效：缺少 targets 列表")
                    mode = str(body.get("mode") or "merge")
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
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "imported_count": count,
                            "missing_zvols": missing_zvols,
                        },
                    )
                    return

                if os.geteuid() != 0:
                    raise PermissionError("当前进程非 root 权限，无法执行 ZFS / LIO 写操作")

                # ---- ZFS zvol routes ----
                if path == "/api/zvols":
                    preset_key = body.get("preset")
                    preset = zfs_mgr.PRESETS.get(preset_key, {}) if preset_key else {}
                    zvol = zfs_mgr.create_zvol(
                        pool=str(body.get("pool") or ""),
                        name=str(body.get("name") or ""),
                        size_gb=int(body.get("size_gb") or 0),
                        volblocksize=str(body.get("volblocksize") or preset.get("volblocksize", "128K")),
                        compression=str(body.get("compression") or preset.get("compression", "off")),
                        primarycache=str(body.get("primarycache") or preset.get("primarycache", "metadata")),
                        logbias=str(body.get("logbias") or preset.get("logbias", "throughput")),
                        sync=str(body.get("sync") or preset.get("sync", "standard")),
                        thin=bool(body.get("thin", preset.get("thin", False))),
                    )
                    self._send_json(200, {"ok": True, "data": zvol})
                    return

                if path == "/api/zvols/resize":
                    zvol = zfs_mgr.resize_zvol(
                        full_name=str(body.get("name") or ""),
                        new_size_gb=int(body.get("new_size_gb") or 0),
                    )
                    self._send_json(200, {"ok": True, "data": zvol})
                    return

                if path == "/api/zvols/props":
                    zvol = zfs_mgr.update_zvol_props(
                        full_name=str(body.get("name") or ""),
                        compression=body.get("compression"),
                        primarycache=body.get("primarycache"),
                        logbias=body.get("logbias"),
                        sync=body.get("sync"),
                    )
                    self._send_json(200, {"ok": True, "data": zvol})
                    return

                if path == "/api/zvols/destroy":
                    name = str(body.get("name") or "")
                    recursive = bool(body.get("recursive", False))
                    # Refuse if exported by any live or saved target
                    ov = _build_overview(store)
                    for t in ov["targets"]:
                        if t["zvol"] == name:
                            raise ValueError(
                                f"该 zvol 正被 iSCSI Target ({t['iqn']}) 引用，请先删除对应 Target 再销毁卷"
                            )
                    zfs_mgr.destroy_zvol(name, recursive=recursive)
                    self._send_json(200, {"ok": True})
                    return

                # ---- LIO Target routes (hard-blocked if official trim.iscsi is active or owns targets) ----
                if path.startswith("/api/targets"):
                    off = lio_mgr.check_official_iscsi_conflict()
                    if off["state"] == "blocked":
                        reasons = []
                        if off["official_process_running"] or (off["official_active"] and not off["neutralized"]):
                            reasons.append("官方 iSCSI 服务 (iscsimgr_service) 正在运行")
                        elif off["official_enabled"] and not off["neutralized"]:
                            reasons.append("官方 iSCSI 服务已设为开机自启")
                        if off["official_targets"]:
                            iqns = ", ".join(x["iqn"] for x in off["official_targets"])
                            reasons.append(f"检测到官方托管的 Target ({iqns})")
                        detail = "；".join(reasons) or "存在官方 iSCSI 冲突"
                        self._send_json(
                            409,
                            {
                                "ok": False,
                                "error": f"已进入安全锁定模式，拒绝修改 Target：{detail}。本工具不可与飞牛官方 iSCSI 共存，请先处理冲突（如另有 ext4/btrfs 阵列使用官方 iSCSI，请勿使用本工具）。",
                            },
                        )
                        return

                if path == "/api/targets":
                    iqn = str(body.get("iqn") or "").strip().lower()
                    existing = store.get_target(iqn) or {}
                    cfg = {
                        "iqn": iqn,
                        "zvol": str(body.get("zvol") or existing.get("zvol") or "").strip(),
                        "backstore": str(
                            body.get("backstore")
                            or existing.get("backstore")
                            or lio_mgr.sanitize_backstore_name(str(body.get("zvol") or ""))
                        ),
                        "wwn_serial": str(existing.get("wwn_serial") or body.get("wwn_serial") or ""),
                        "port": int(body.get("port") or existing.get("port") or 3260),
                        "allow_all": bool(body.get("allow_all", existing.get("allow_all", False))),
                        "read_only": bool(body.get("read_only", existing.get("read_only", False))),
                        "emulate_write_cache": bool(
                            body.get("emulate_write_cache", existing.get("emulate_write_cache", False))
                        ),
                        "chap_enabled": bool(body.get("chap_enabled", existing.get("chap_enabled", False))),
                        "chap_user": str(body.get("chap_user", existing.get("chap_user", ""))),
                        "chap_password": str(
                            body.get("chap_password")
                            if body.get("chap_password") not in (None, "")
                            else existing.get("chap_password", "")
                        ),
                        "acls": body.get("acls", existing.get("acls", [])),
                        "auto_start": bool(body.get("auto_start", existing.get("auto_start", True))),
                        "enabled": True,
                    }
                    applied = lio_mgr.apply_target(cfg, wait_dev_sec=5)
                    applied["auto_start"] = cfg["auto_start"]
                    store.upsert_target(applied)
                    self._send_json(200, {"ok": True, "data": applied})
                    return

                if path == "/api/targets/adopt":
                    iqn = str(body.get("iqn") or "").strip().lower()
                    ov = _build_overview(store)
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
                    self._send_json(200, {"ok": True, "data": cfg})
                    return

                if path == "/api/targets/toggle":
                    iqn = str(body.get("iqn") or "").strip().lower()
                    enable = bool(body.get("enable"))
                    force = bool(body.get("force", False))
                    cfg = store.get_target(iqn)
                    if not cfg:
                        raise ValueError(f"配置中未找到 Target: {iqn}（如为外部创建的 Target，请先点“接管”）")
                    if enable:
                        applied = lio_mgr.apply_target(cfg, wait_dev_sec=5)
                        applied["enabled"] = True
                        store.upsert_target(applied)
                    else:
                        lio_mgr.teardown_target(iqn, force=force)
                        cfg["enabled"] = False
                        store.upsert_target(cfg)
                    self._send_json(200, {"ok": True})
                    return

                if path == "/api/targets/delete":
                    iqn = str(body.get("iqn") or "").strip().lower()
                    force = bool(body.get("force", False))
                    lio_mgr.teardown_target(iqn, force=force)
                    store.remove_target(iqn)
                    self._send_json(200, {"ok": True})
                    return

                if path == "/api/targets/restore":
                    include_disabled = bool(body.get("include_disabled", False))
                    targets = store.get_targets()
                    if include_disabled:
                        for t in targets:
                            t["enabled"] = True
                            store.upsert_target(t)
                    report = lio_mgr.restore_all_targets(targets, wait_dev_sec=5, boot_mode=False)
                    self._send_json(200, {"ok": True, "data": report})
                    return

                self._send_json(404, {"ok": False, "error": "接口不存在"})
            except (zfs_mgr.ZFSError, lio_mgr.LIOError, ValueError, PermissionError) as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            except Exception as exc:
                LOG.exception("POST %s failed", path)
                self._send_json(500, {"ok": False, "error": f"服务器内部错误: {exc}"})

    return Handler


def main() -> int:
    parser = argparse.ArgumentParser(description="fnOS ZFS iSCSI Manager")
    parser.add_argument("--host", default=os.environ.get("BIND_HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("WEB_PORT", "32680")))
    parser.add_argument(
        "--config",
        default=os.environ.get(
            "CONFIG_PATH",
            str(Path(os.environ.get("TRIM_PKGVAR", "/tmp/fnos-zfs-iscsi")) / "config.json"),
        ),
    )
    parser.add_argument("--restore-only", action="store_true")
    parser.add_argument("--no-restore", action="store_true")
    args = parser.parse_args()

    store = ConfigStore(args.config)

    # Optional initial password passed by fnOS install wizard (only sets if none configured yet)
    init_pwd = os.environ.get("INIT_ADMIN_PASSWORD", "").strip()
    if init_pwd and not store.has_password() and len(init_pwd) >= 6:
        store.set_password(init_pwd)
        LOG.info("Initialized Web UI password from wizard setting")

    if args.restore_only:
        off = lio_mgr.check_official_iscsi_conflict()
        if off["state"] == "blocked":
            LOG.warning("Official iSCSI conflict detected (%s); refusing boot restore to protect existing targets.", off)
            return 0
        if not store.get_boot_auto_restore():
            LOG.info("Global boot_auto_restore is disabled (manual mode); skipping boot restore.")
            return 0
        report = lio_mgr.restore_all_targets(store.get_targets(), wait_dev_sec=30, boot_mode=True)
        LOG.info("Restore report: %s", json.dumps(report, ensure_ascii=False))
        return 0

    if not args.no_restore and os.geteuid() == 0:
        def _bg_restore() -> None:
            off = lio_mgr.check_official_iscsi_conflict()
            if off["state"] == "blocked":
                LOG.warning("Official iSCSI conflict detected on startup; skipping automatic Target restore.")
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

    httpd = ThreadingHTTPServer((args.host, args.port), make_handler(store, WWW_DIR))
    httpd.daemon_threads = True

    def _handle_sig(signum: int, _frame: Any) -> None:
        LOG.info("Received signal %d, shutting down HTTP server (LIO targets stay intact)...", signum)
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    LOG.info("fnOS ZFS iSCSI Manager listening on http://%s:%d (config=%s)", args.host, args.port, args.config)
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
