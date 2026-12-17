#!/usr/bin/env python3
"""Atomic JSON configuration store for ZFS iSCSI Manager (root-owned 0600)."""

import json
import os
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, Optional

DEFAULT_CONFIG: Dict[str, Any] = {
    "version": 1,
    "settings": {
        "default_iscsi_port": 3260,
        "boot_auto_restore": True,
        "onboarding_done": False,
    },
    "targets": [],
}


class ConfigStore:
    def __init__(self, path: str):
        self.path = Path(path)
        self.lock = threading.RLock()
        self._ensure_loaded()

    def _ensure_loaded(self) -> None:
        with self.lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if not self.path.exists():
                self._data = json.loads(json.dumps(DEFAULT_CONFIG))
                self._save_unlocked()
            else:
                try:
                    raw = json.loads(self.path.read_text(encoding="utf-8"))
                    merged = json.loads(json.dumps(DEFAULT_CONFIG))
                    for k in ("default_iscsi_port", "boot_auto_restore", "onboarding_done"):
                        if k in raw.get("settings", {}):
                            merged["settings"][k] = raw["settings"][k]
                    merged["targets"] = raw.get("targets", [])
                    self._data = merged
                except Exception:
                    backup = self.path.with_suffix(".corrupt.bak")
                    try:
                        self.path.replace(backup)
                    except OSError:
                        pass
                    self._data = json.loads(json.dumps(DEFAULT_CONFIG))
                    self._save_unlocked()

    def _save_unlocked(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".cfg_", dir=str(self.path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(self._data, f, ensure_ascii=False, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp_name, 0o600)
            os.replace(tmp_name, self.path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def get_all(self) -> Dict[str, Any]:
        with self.lock:
            return json.loads(json.dumps(self._data))

    def get_boot_auto_restore(self) -> bool:
        with self.lock:
            return bool(self._data["settings"].get("boot_auto_restore", True))

    def set_boot_auto_restore(self, enabled: bool) -> bool:
        with self.lock:
            self._data["settings"]["boot_auto_restore"] = bool(enabled)
            self._save_unlocked()
            return bool(enabled)

    def get_onboarding_done(self) -> bool:
        with self.lock:
            return bool(self._data["settings"].get("onboarding_done", False))

    def set_onboarding_done(self, done: bool) -> bool:
        with self.lock:
            self._data["settings"]["onboarding_done"] = bool(done)
            self._save_unlocked()
            return bool(done)

    def get_targets(self) -> list:
        with self.lock:
            return json.loads(json.dumps(self._data.get("targets", [])))

    def get_target(self, iqn: str) -> Optional[Dict[str, Any]]:
        with self.lock:
            for t in self._data.get("targets", []):
                if t.get("iqn") == iqn:
                    return json.loads(json.dumps(t))
            return None

    def upsert_target(self, target: Dict[str, Any]) -> Dict[str, Any]:
        with self.lock:
            targets = self._data.setdefault("targets", [])
            for idx, existing in enumerate(targets):
                if existing.get("iqn") == target.get("iqn"):
                    targets[idx] = target
                    self._save_unlocked()
                    return json.loads(json.dumps(target))
            targets.append(target)
            self._save_unlocked()
            return json.loads(json.dumps(target))

    def remove_target(self, iqn: str) -> bool:
        with self.lock:
            targets = self._data.get("targets", [])
            new_targets = [t for t in targets if t.get("iqn") != iqn]
            if len(new_targets) == len(targets):
                return False
            self._data["targets"] = new_targets
            self._save_unlocked()
            return True

    def export_backup(self, hostname: str) -> Dict[str, Any]:
        with self.lock:
            return {
                "format": "zfs-iscsi-backup",
                "version": 1,
                "exported_at": int(time.time()),
                "hostname": hostname,
                "boot_auto_restore": bool(self._data["settings"].get("boot_auto_restore", True)),
                "targets": json.loads(json.dumps(self._data.get("targets", []))),
            }

    def import_backup(
        self,
        targets: list,
        boot_auto_restore: Optional[bool] = None,
        replace: bool = False,
    ) -> int:
        with self.lock:
            if replace:
                self._data["targets"] = json.loads(json.dumps(targets))
            else:
                existing = {t["iqn"]: idx for idx, t in enumerate(self._data.get("targets", []))}
                cur = self._data.setdefault("targets", [])
                for t in targets:
                    iqn = t["iqn"]
                    if iqn in existing:
                        cur[existing[iqn]] = json.loads(json.dumps(t))
                    else:
                        existing[iqn] = len(cur)
                        cur.append(json.loads(json.dumps(t)))
            if boot_auto_restore is not None:
                self._data["settings"]["boot_auto_restore"] = bool(boot_auto_restore)
            self._save_unlocked()
            return len(targets)
