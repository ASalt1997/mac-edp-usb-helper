"""Root-privileged LaunchDaemon backend for EdpUsbApp.

Listens on a UID-restricted Unix domain socket and ONLY accesses strictly verified
external physical USB disks. Never touches internal Mac disks.
"""
import ctypes
import json
import os
import secrets
import signal
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from disk_safety import find_verified_usb_disk, list_external_usb_disks
from edp_format import (
    decrypt_volume_data,
    detect_exchange_layout,
    has_edp_legacy_signature,
    parse_metadata,
    validate_bounds,
    verify_and_unwrap_key,
)
from journal_commit import commit_session, recover_if_needed

APP_RESOURCES = Path(__file__).resolve().parent.parent
NTFS_BIN_DIR = APP_RESOURCES / "ntfs-bin"
STATE_DIR = Path("/Library/Application Support/EdpUsbApp")
CONFIG_PATH = STATE_DIR / "config.json"
SOCKET_PATH = STATE_DIR / "helper.sock"
JOURNAL_DIR = STATE_DIR / "journals"


def _load_config():
    if not CONFIG_PATH.exists():
        raise RuntimeError(f"Missing helper config: {CONFIG_PATH}")
    return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))


def _peer_uid(conn: socket.socket) -> int:
    libc = ctypes.CDLL(None, use_errno=True)
    uid = ctypes.c_uint()
    gid = ctypes.c_uint()
    if libc.getpeereid(conn.fileno(), ctypes.byref(uid), ctypes.byref(gid)) != 0:
        raise OSError(ctypes.get_errno(), "getpeereid failed")
    return uid.value


class ActiveExchange:
    """In-memory unlocked USB session serving decrypted SM4 blocks over 127.0.0.1 HTTP."""

    def __init__(self, item: dict, meta: dict, key: bytes, filesystem: str, readonly: bool, crypto_mode: str = "sm4_ecb"):
        self.item = item
        self.meta = meta
        self.key = key
        self.start = meta["start"]
        self.size = meta["size"]
        self.total = item["total"]
        self.filesystem = filesystem
        self.readonly = readonly
        self.crypto_mode = crypto_mode
        self.identity = meta["identity"]
        self.lock = threading.RLock()
        self.fd = os.open("/dev/r" + item["disk"], os.O_RDONLY)
        self.token = secrets.token_urlsafe(24)
        self.ntfs_mount = None
        self.server = None
        self.thread = None
        self.url = None
        self._start_http()

    def _reconnect(self):
        disk_id = find_verified_usb_disk(self.total, self.meta["reference"])
        new_fd = os.open("/dev/r" + disk_id, os.O_RDONLY)
        old_fd = self.fd
        self.fd = new_fd
        self.item["disk"] = disk_id
        try:
            os.close(old_fd)
        except OSError:
            pass

    def reopen_fd(self):
        with self.lock:
            self._reconnect()

    def raw_read(self, offset: int, length: int) -> bytes:
        with self.lock:
            if self.fd is None:
                raise OSError("session closed")
            try:
                data = os.pread(self.fd, length, offset)
                if len(data) != length:
                    raise OSError("short read")
                return data
            except OSError:
                if self.fd is None:
                    raise
                self._reconnect()
                data = os.pread(self.fd, length, offset)
                if len(data) != length:
                    raise OSError("读取 U 盘数据不完整")
                return data

    def decrypted_read(self, offset: int, length: int) -> bytes:
        aligned_start = (offset // 512) * 512
        aligned_end = ((offset + length + 511) // 512) * 512
        aligned_end = min(aligned_end, self.size)
        ct = self.raw_read(self.start + aligned_start, aligned_end - aligned_start)
        pt = decrypt_volume_data(ct, self.key, self.crypto_mode)
        rel = offset - aligned_start
        return pt[rel : rel + length]

    def _start_http(self):
        exchange = self
        expected_path = f"/{self.token}/exchange.dmg"

        class BlockHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                pass

            def do_HEAD(self):
                if self.path != expected_path:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(exchange.size))
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()

            def do_GET(self):
                if self.path != expected_path:
                    self.send_error(404)
                    return
                rng = self.headers.get("Range")
                if rng and rng.startswith("bytes="):
                    spec = rng[6:].split(",")[0].strip()
                    s_str, e_str = spec.split("-", 1)
                    start = int(s_str) if s_str else 0
                    end = int(e_str) if e_str else exchange.size - 1
                    end = min(end, exchange.size - 1)
                    if start < 0 or start > end or start >= exchange.size:
                        self.send_error(416)
                        return
                    length = end - start + 1
                    self.send_response(206)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Range", f"bytes {start}-{end}/{exchange.size}")
                    self.send_header("Content-Length", str(length))
                    self.end_headers()
                    pos = start
                    rem = length
                    while rem > 0:
                        chunk = min(rem, 1048576)
                        data = exchange.decrypted_read(pos, chunk)
                        self.wfile.write(data)
                        pos += chunk
                        rem -= chunk
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Length", str(exchange.size))
                    self.end_headers()
                    pos = 0
                    while pos < exchange.size:
                        chunk = min(exchange.size - pos, 1048576)
                        self.wfile.write(exchange.decrypted_read(pos, chunk))
                        pos += chunk

        class ReuseThreadingHTTPServer(ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True

        self.server = ReuseThreadingHTTPServer(("127.0.0.1", 0), BlockHandler)
        port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{port}{expected_path}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def to_dict(self) -> dict:
        return {
            "identity": self.identity,
            "disk": self.item["disk"],
            "label": self.item["label"],
            "size": self.size,
            "total": self.total,
            "filesystem": self.filesystem,
            "readonly": self.readonly,
            "url": self.url,
            "ntfs_mount": self.ntfs_mount,
        }

    def shutdown(self):
        if self.server is not None:
            try:
                self.server.shutdown()
                self.server.server_close()
            except Exception:
                pass
            self.server = None
        with self.lock:
            if self.fd is not None:
                try:
                    os.close(self.fd)
                except OSError:
                    pass
                self.fd = None


class DaemonState:
    def __init__(self, config: dict):
        self.config = config
        self.uid = int(config["uid"])
        self.gid = int(config["gid"])
        self.shadows_dir = Path(config["shadows_dir"])
        self.sessions: dict[str, ActiveExchange] = {}
        self.lock = threading.RLock()

    def probe(self) -> dict:
        disks = []
        unsupported = []
        fda_missing = False
        external_items = list_external_usb_disks()

        for item in external_items:
            fd = None
            try:
                fd = os.open("/dev/r" + item["disk"], os.O_RDONLY)
                head = os.pread(fd, 16 * 512, 0)
                if not has_edp_legacy_signature(head):
                    continue
                meta = parse_metadata(head)
                validate_bounds(meta, item["total"])
                with self.lock:
                    active = self.sessions.get(meta["identity"])
                entry = {
                    "identity": meta["identity"],
                    "disk": item["disk"],
                    "label": item["label"],
                    "total": item["total"],
                    "exchange_size": meta["size"],
                    "version": f"0x{meta['version']:x}",
                    "cipher": "SM4",
                    "unlocked": active is not None,
                    "session": active.to_dict() if active is not None else None,
                }
                disks.append(entry)
            except ValueError as e:
                unsupported.append({"disk": item["disk"], "label": item["label"], "reason": str(e)})
            except OSError as e:
                if e.errno in (1, 13):
                    fda_missing = True
                else:
                    unsupported.append({"disk": item["disk"], "label": item["label"], "reason": str(e)})
            finally:
                if fd is not None:
                    os.close(fd)

        # Also include any active sessions whose physical disk is temporarily unmounted/busy
        seen_ids = {d["identity"] for d in disks}
        with self.lock:
            for ident, active in list(self.sessions.items()):
                if ident not in seen_ids:
                    disks.append({
                        "identity": ident,
                        "disk": active.item["disk"],
                        "label": active.item["label"],
                        "total": active.total,
                        "exchange_size": active.size,
                        "version": f"0x{active.meta['version']:x}",
                        "cipher": "SM4",
                        "unlocked": True,
                        "session": active.to_dict(),
                    })

        return {
            "ok": True,
            "fda_missing": fda_missing,
            "external_count": len(external_items),
            "disks": disks,
            "unsupported": unsupported,
        }

    def unlock(self, identity: str, password: str, readonly: bool = False) -> dict:
        with self.lock:
            existing = self.sessions.get(identity)
            if existing is not None:
                if existing.readonly == readonly:
                    return {"ok": True, "session": existing.to_dict(), "reused": True}
                existing.shutdown()
                del self.sessions[identity]

        # Re-probe to find matching external USB disk
        target_item = None
        target_meta = None
        for item in list_external_usb_disks():
            fd = None
            try:
                fd = os.open("/dev/r" + item["disk"], os.O_RDONLY)
                head = os.pread(fd, 16 * 512, 0)
                if not has_edp_legacy_signature(head):
                    continue
                meta = parse_metadata(head)
                if meta["identity"] == identity:
                    validate_bounds(meta, item["total"])
                    target_item = item
                    target_meta = meta
                    break
            except Exception:
                continue
            finally:
                if fd is not None:
                    os.close(fd)

        if target_item is None or target_meta is None:
            raise ValueError("未检测到所选 U 盘，请确认 U 盘已插好并刷新列表。")

        key = verify_and_unwrap_key(target_meta, password)
        del password

        # Probe boot sector (auto-detecting SM4/plain/AES and inner MBR/GPT partitions)
        temp_ex = ActiveExchange(target_item, target_meta, key, "unknown", readonly)
        try:
            detected = detect_exchange_layout(
                temp_ex.raw_read,
                target_meta["start"],
                target_meta["size"],
                key,
                target_meta["record"],
            )
            fs_type = detected["filesystem"]
            if fs_type == "unknown":
                diag = detected.get("diagnostics", {})
                diag_text = json.dumps(diag, ensure_ascii=False)
                raise ValueError(
                    f"DIAG:{diag_text}\n"
                    f"无法识别该 U 盘交换区的文件系统或加密模式（密码已验证通过，但引导扇区格式特殊）。"
                    f"请点击下方「复制诊断信息」发送给开发者以便适配（不含任何密码或文件内容）。"
                )
            temp_ex.crypto_mode = detected["mode"]
            temp_ex.start = detected["start"]
            temp_ex.size = detected["size"]
            recovered = False
            if not readonly:
                recovered = recover_if_needed(temp_ex, JOURNAL_DIR)
            if fs_type == "FAT16" and not readonly:
                readonly = True
            temp_ex.filesystem = fs_type
            temp_ex.readonly = readonly
            with self.lock:
                self.sessions[identity] = temp_ex
            return {"ok": True, "session": temp_ex.to_dict(), "recovered": recovered}
        except Exception:
            temp_ex.shutdown()
            raise

    def prepare_mount_dir(self, identity: str) -> dict:
        with self.lock:
            ex = self.sessions.get(identity)
            if ex is None:
                raise ValueError("没有找到对应的已解锁会话")
            mount_path = Path("/Volumes") / f"安全交换区-{identity[:8]}"
            mount_path.mkdir(mode=0o700, exist_ok=True)
            if not mount_path.is_mount():
                os.chown(mount_path, self.uid, self.gid)
            ex.ntfs_mount = str(mount_path)
            return {"ok": True, "ntfs_mount": str(mount_path), "session": ex.to_dict()}

    def save_and_close(self, identity: str, eject_usb: bool = True) -> dict:
        with self.lock:
            ex = self.sessions.get(identity)
            if ex is None:
                raise ValueError("没有找到需要保存的打开会话")
            if ex.readonly:
                raise ValueError("当前为只读模式，无需保存；请点击“安全关闭”即可。")
            session_dict = ex.to_dict()

        shadow_path = self.shadows_dir / f"{identity}.shadow"
        wlog_path = self.shadows_dir / f"{identity}.wlog"
        result = commit_session(
            ex,
            session_dict,
            shadow_path,
            JOURNAL_DIR,
            NTFS_BIN_DIR,
            eject_usb=eject_usb,
            write_log_path=wlog_path if wlog_path.exists() else None,
        )
        with self.lock:
            ex.shutdown()
            self.sessions.pop(identity, None)
        return {"ok": True, "result": result}

    def commit_repair(self, identity: str) -> dict:
        with self.lock:
            ex = self.sessions.get(identity)
            if ex is None:
                raise ValueError("没有找到对应的修复会话")
            if ex.readonly or ex.filesystem != "NTFS":
                raise ValueError("当前会话不支持 NTFS 标记修复")
            session_dict = ex.to_dict()

        repair_shadow = self.shadows_dir / f"{identity}.repair.shadow"
        repair_wlog = self.shadows_dir / f"{identity}.repair.wlog"
        result = commit_session(
            ex,
            session_dict,
            repair_shadow,
            JOURNAL_DIR,
            NTFS_BIN_DIR,
            eject_usb=False,
            repair_only=True,
            write_log_path=repair_wlog,
        )
        try:
            ex.reopen_fd()
        except Exception:
            pass
        return {"ok": True, "result": result}

    def close_session(self, identity: str, eject_usb: bool = False) -> dict:
        with self.lock:
            ex = self.sessions.get(identity)
            if ex is None:
                return {"ok": True, "closed": False}
            ntfs_mount = ex.ntfs_mount
            disk_id = None
            try:
                disk_id = find_verified_usb_disk(ex.total, ex.meta["reference"])
            except Exception:
                pass
            ex.shutdown()
            self.sessions.pop(identity, None)

        if ntfs_mount:
            p = Path(ntfs_mount)
            if p.exists() and not p.is_mount():
                try:
                    p.rmdir()
                except OSError:
                    pass

        for fname in (
            f"{identity}.shadow",
            f"{identity}.wlog",
            f"{identity}.repair.shadow",
            f"{identity}.repair.wlog",
        ):
            p = self.shadows_dir / fname
            try:
                if p.exists():
                    p.unlink()
            except OSError:
                pass

        ejected = False
        if eject_usb and disk_id:
            r = subprocess.run(["/usr/sbin/diskutil", "eject", disk_id], capture_output=True, timeout=30)
            ejected = r.returncode == 0

        return {"ok": True, "closed": True, "ejected": ejected}


def _handle_client(conn: socket.socket, state: DaemonState):
    try:
        if _peer_uid(conn) != state.uid:
            return
        with conn.makefile("r", encoding="utf-8") as reader, conn.makefile("w", encoding="utf-8", buffering=1) as writer:
            for line in reader:
                line = line.strip()
                if not line:
                    continue
                try:
                    req = json.loads(line)
                    action = req.get("action")
                    if action == "ping":
                        resp = {"ok": True, "uid": state.uid, "pid": os.getpid()}
                    elif action == "probe":
                        resp = state.probe()
                    elif action == "unlock":
                        resp = state.unlock(
                            req["identity"],
                            req.pop("password", ""),
                            bool(req.get("readonly", False)),
                        )
                    elif action == "prepare_mount_dir":
                        resp = state.prepare_mount_dir(req["identity"])
                    elif action == "save_and_close":
                        resp = state.save_and_close(req["identity"], bool(req.get("eject", True)))
                    elif action == "commit_repair":
                        resp = state.commit_repair(req["identity"])
                    elif action == "close_session":
                        resp = state.close_session(req["identity"], bool(req.get("eject", False)))
                    else:
                        resp = {"ok": False, "error": f"未知操作：{action}"}
                except Exception as exc:
                    resp = {"ok": False, "error": str(exc)}
                writer.write(json.dumps(resp, ensure_ascii=False) + "\n")
                writer.flush()
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def main():
    if os.geteuid() != 0:
        sys.stderr.write("helper_daemon must run as root\n")
        sys.exit(1)

    STATE_DIR.mkdir(mode=0o755, parents=True, exist_ok=True)
    JOURNAL_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    config = _load_config()
    state = DaemonState(config)

    if SOCKET_PATH.exists():
        try:
            SOCKET_PATH.unlink()
        except OSError:
            pass

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(SOCKET_PATH))
    os.chmod(SOCKET_PATH, 0o600)
    os.chown(SOCKET_PATH, state.uid, state.gid)
    srv.listen(16)

    def _on_term(signum, frame):
        with state.lock:
            for ex in list(state.sessions.values()):
                ex.shutdown()
            state.sessions.clear()
        try:
            srv.close()
        except OSError:
            pass
        try:
            if SOCKET_PATH.exists():
                SOCKET_PATH.unlink()
        except OSError:
            pass
        sys.exit(0)

    signal.signal(signal.SIGTERM, _on_term)
    signal.signal(signal.SIGINT, _on_term)

    while True:
        try:
            conn, _ = srv.accept()
        except OSError:
            break
        threading.Thread(target=_handle_client, args=(conn, state), daemon=True).start()


if __name__ == "__main__":
    main()
