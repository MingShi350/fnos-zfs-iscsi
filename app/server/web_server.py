#!/usr/bin/env python3
"""Unprivileged Web/API frontend for ZFS iSCSI Manager.

Security architecture:
  - Runs strictly as a NON-ROOT user (e.g. nobody:nogroup); refuses to serve as root unless --allow-root is passed for local dev.
  - Listens ONLY on the fnOS unified gateway Unix Domain Socket (${TRIM_APPDEST}/app.sock); opens ZERO TCP ports (no 0.0.0.0 exposure).
  - Enforces fnOS gateway administrator authentication (X-Trim-Isadmin == true) on every HTML and API request; zero anonymous endpoints.
  - Delegates ZFS/LIO operations to the local-only privileged_worker.py via a strict allowlist Unix socket RPC.
"""

import argparse
import datetime
import json
import logging
import os
import signal
import socket
import socketserver
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
WWW_DIR = SCRIPT_DIR.parent / "www"
ICON_PATH = SCRIPT_DIR.parent / "ui" / "images" / "icon_64.png"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [web][%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
LOG = logging.getLogger("zfs-iscsi-web")


def call_worker(worker_sock: str, action: str, params: Optional[Dict[str, Any]] = None, timeout: float = 65.0) -> Tuple[int, Dict[str, Any]]:
    payload = json.dumps({"action": action, "params": params or {}}, ensure_ascii=False).encode("utf-8") + b"\n"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            s.connect(worker_sock)
        except OSError as exc:
            return 503, {"ok": False, "error": f"后台特权服务暂未就绪 ({exc})"}
        s.sendall(payload)
        chunks = []
        while True:
            buf = s.recv(65536)
            if not buf:
                break
            chunks.append(buf)
            if b"\n" in buf:
                break
    raw = b"".join(chunks).strip()
    if not raw:
        return 502, {"ok": False, "error": "后台服务未返回响应"}
    try:
        res = json.loads(raw.decode("utf-8"))
        return int(res.get("status", 500)), res.get("body", {"ok": False, "error": "响应格式异常"})
    except Exception as exc:
        return 502, {"ok": False, "error": f"后台响应解析失败: {exc}"}


class UnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True

    def server_bind(self) -> None:
        super().server_bind()
        self.server_name = "localhost"
        self.server_port = 0


def make_handler(worker_sock: str, gateway_prefix: str, www_dir: Path):
    prefix = gateway_prefix.rstrip("/")

    class GatewayHTTPHandler(BaseHTTPRequestHandler):
        server_version = "ZFS-iSCSI-Manager/1.3"
        # UnixStreamServer passes empty client_address; keep BaseHTTPRequestHandler happy
        def address_string(self) -> str:
            return self.headers.get("X-Forwarded-For") or "gateway"

        def log_message(self, fmt: str, *args: Any) -> None:
            LOG.info("%s - %s", self.address_string(), fmt % args)

        def _strip_prefix(self, raw_path: str) -> str:
            if prefix and raw_path.startswith(prefix):
                rest = raw_path[len(prefix) :]
                return rest if rest else "/"
            return raw_path or "/"

        def _check_admin_gateway(self) -> Tuple[bool, str]:
            """Enforce fnOS unified gateway admin authentication (trusted only over app.sock)."""
            is_admin_raw = (self.headers.get("X-Trim-Isadmin") or "").strip().lower()
            username = (self.headers.get("X-Trim-Username") or "").strip()
            userid = (self.headers.get("X-Trim-Userid") or "").strip()
            if is_admin_raw in ("true", "1", "yes"):
                return True, username or (f"uid:{userid}" if userid else "admin")
            return False, username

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

        def _send_bytes(self, status: int, data: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(data)

        def _send_forbidden_html(self) -> None:
            html = (
                "<!DOCTYPE html><html lang='zh-CN'><head><meta charset='UTF-8'>"
                "<title>访问受限</title>"
                "<style>body{background:#0f141c;color:#e7edf5;font-family:sans-serif;display:flex;"
                "align-items:center;justify-content:center;min-height:100vh;margin:0;}"
                ".box{background:#171e29;border:1px solid #ef4444;border-radius:14px;padding:28px 34px;max-width:460px;}"
                "h2{margin:0 0 10px;color:#f87171;font-size:18px;}p{margin:0;color:#94a3b8;font-size:14px;line-height:1.6;}</style>"
                "</head><body><div class='box'><h2>403 · 仅限 NAS 管理员访问</h2>"
                "<p>本应用涉及 ZFS 存储卷与 iSCSI 块设备管理，请以管理员账号登录系统后，从桌面图标进入。</p>"
                "</div></body></html>"
            ).encode("utf-8")
            self._send_bytes(403, html, "text/html; charset=utf-8")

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
            path = self._strip_prefix(parsed.path)
            query = urllib.parse.parse_qs(parsed.query)

            if path == "/favicon.ico":
                if ICON_PATH.is_file():
                    self._send_bytes(200, ICON_PATH.read_bytes(), "image/png")
                else:
                    self.send_response(204)
                    self.end_headers()
                return

            ok_admin, admin_user = self._check_admin_gateway()
            if not ok_admin:
                if path.startswith("/api/"):
                    self._send_json(403, {"ok": False, "error": "访问被拒绝：仅允许已登录的 NAS 管理员通过系统桌面入口访问"})
                else:
                    self._send_forbidden_html()
                return

            if path in ("/", "/index.html"):
                idx_file = www_dir / "index.html"
                if not idx_file.is_file():
                    self.send_error(404, "Not Found")
                    return
                self._send_bytes(200, idx_file.read_bytes(), "text/html; charset=utf-8")
                return

            if path == "/api/health":
                self._send_json(200, {"ok": True, "web_uid": os.geteuid(), "admin_user": admin_user})
                return

            if path == "/api/overview":
                code, body = call_worker(worker_sock, "overview")
                if code == 200 and body.get("ok") and isinstance(body.get("data"), dict):
                    body["data"]["admin_user"] = admin_user
                    body["data"]["web_non_root"] = os.geteuid() != 0
                self._send_json(code, body)
                return

            if path == "/api/zvols/snapshots":
                ds = (query.get("dataset") or [""])[0]
                code, body = call_worker(worker_sock, "list_snapshots", {"dataset": ds})
                self._send_json(code, body)
                return

            if path == "/api/config/export":
                code, body = call_worker(worker_sock, "export_backup")
                if code != 200 or not body.get("ok"):
                    self._send_json(code, body)
                    return
                stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
                fname = f"zfs-iscsi-backup-{stamp}.json"
                self._send_json(
                    200,
                    body["data"],
                    [("Content-Disposition", f'attachment; filename="{fname}"')],
                )
                return

            self._send_json(404, {"ok": False, "error": "接口不存在"})

        def do_POST(self) -> None:
            ok_admin, _admin_user = self._check_admin_gateway()
            if not ok_admin:
                self._send_json(403, {"ok": False, "error": "访问被拒绝：仅允许已登录的 NAS 管理员通过系统桌面入口访问"})
                return

            parsed = urllib.parse.urlparse(self.path)
            path = self._strip_prefix(parsed.path)

            try:
                body = self._read_json_body()
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": f"JSON 解析失败: {exc}"})
                return

            route_map = {
                "/api/settings/boot": "set_boot_policy",
                "/api/settings/onboarding": "set_onboarding",
                "/api/config/import": "import_backup",
                "/api/zvols": "create_zvol",
                "/api/zvols/resize": "resize_zvol",
                "/api/zvols/props": "update_zvol_props",
                "/api/zvols/destroy": "destroy_zvol",
                "/api/targets": "upsert_target",
                "/api/targets/adopt": "adopt_target",
                "/api/targets/toggle": "toggle_target",
                "/api/targets/delete": "delete_target",
                "/api/targets/restore": "restore_targets",
            }
            action = route_map.get(path)
            if not action:
                self._send_json(404, {"ok": False, "error": "接口不存在"})
                return

            code, resp = call_worker(worker_sock, action, body)
            self._send_json(code, resp)

    return GatewayHTTPHandler


def main() -> int:
    parser = argparse.ArgumentParser(description="ZFS iSCSI Manager Unprivileged Gateway Web Server")
    parser.add_argument(
        "--socket",
        default=os.environ.get("GATEWAY_SOCKET", str(SCRIPT_DIR.parent / "app.sock")),
        help="Unix socket path exposed to system unified gateway",
    )
    parser.add_argument(
        "--worker-socket",
        default=os.environ.get("WORKER_SOCKET", "/tmp/zfs-iscsi-worker.sock"),
        help="Private Unix socket of privileged_worker.py",
    )
    parser.add_argument(
        "--prefix",
        default=os.environ.get("GATEWAY_PREFIX", "/app/fnos-zfs-iscsi"),
        help="Gateway URL prefix to strip",
    )
    parser.add_argument("--allow-root", action="store_true", help="Only for local development tests")
    args = parser.parse_args()

    if os.geteuid() == 0 and not args.allow_root:
        LOG.error("Refusing to run Web/API process as root! Launch via non-root user (e.g. nobody).")
        return 1

    sock_path = Path(args.socket)
    sock_path.parent.mkdir(parents=True, exist_ok=True)
    if sock_path.exists():
        sock_path.unlink()

    srv = UnixHTTPServer(str(sock_path), make_handler(args.worker_socket, args.prefix, WWW_DIR))
    # Allow root-owned trim_http_cgi / gateway to connect while keeping socket inside app target dir
    os.chmod(sock_path, 0o755)

    def _handle_sig(signum: int, _frame: Any) -> None:
        LOG.info("Web server received signal %d, shutting down...", signum)
        threading.Thread(target=srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    LOG.info(
        "Unprivileged Web/API listening on unix:%s (uid=%d, gid=%d, prefix=%s, zero TCP ports)",
        sock_path,
        os.geteuid(),
        os.getegid(),
        args.prefix,
    )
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
