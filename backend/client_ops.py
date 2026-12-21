"""User-side CLI bridge invoked by the native SwiftUI app."""
import json
import os
import plistlib
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

APP_RESOURCES = Path(__file__).resolve().parent.parent
NTFS_BIN_DIR = APP_RESOURCES / "ntfs-bin"
SOCKET_PATH = Path("/Library/Application Support/EdpUsbApp/helper.sock")
USER_SESSIONS_DIR = Path.home() / "Library/Application Support/EdpUsbApp/sessions"


def _rpc(payload: dict, timeout: float = 300.0) -> dict:
    if not SOCKET_PATH.exists():
        return {"ok": False, "daemon_missing": True, "error": "后台安全服务未运行，请点击“修复后台服务”或在系统设置中允许后台项。"}
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(str(SOCKET_PATH))
    except OSError as e:
        sock.close()
        return {"ok": False, "daemon_missing": True, "error": f"无法连接后台安全服务：{e}"}
    try:
        with sock.makefile("r", encoding="utf-8") as r, sock.makefile("w", encoding="utf-8", buffering=1) as w:
            w.write(json.dumps(payload, ensure_ascii=False) + "\n")
            w.flush()
            line = r.readline()
            if not line:
                return {"ok": False, "error": "后台安全服务连接意外断开"}
            return json.loads(line)
    finally:
        sock.close()


def _hdiutil_images():
    raw = subprocess.check_output(["/usr/bin/hdiutil", "info", "-plist"], timeout=15)
    return plistlib.loads(raw).get("images", [])


def _find_mount_for_session(session: dict):
    if not session:
        return None
    if session.get("filesystem") == "NTFS" and not session.get("readonly"):
        mp = session.get("ntfs_mount")
        if mp and Path(mp).is_mount():
            return mp
    url = session.get("url")
    for img in _hdiutil_images():
        if img.get("image-path") == url:
            for e in img.get("system-entities", []):
                if e.get("mount-point"):
                    return e["mount-point"]
    return None


def _wait_http_ready(url: str):
    for _ in range(50):
        try:
            req = urllib.request.Request(url, method="HEAD")
            with urllib.request.urlopen(req, timeout=2) as resp:
                if resp.status == 200:
                    return
        except Exception:
            time.sleep(0.1)
    raise RuntimeError("本地解密服务启动超时")


def _detach_stale_for_shadow(shadow: Path, keep_url: str):
    for img in _hdiutil_images():
        same_shadow = img.get("shadow-path") == str(shadow) and img.get("image-path") != keep_url
        if same_shadow:
            dev = next((e["dev-entry"] for e in img.get("system-entities", []) if e.get("dev-entry")), None)
            if dev:
                subprocess.run(["/usr/bin/hdiutil", "detach", dev], capture_output=True, timeout=30)


def _mount_session(session: dict, open_finder: bool = True) -> str:
    USER_SESSIONS_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    url = session["url"]
    identity = session["identity"]
    fs_type = session.get("filesystem", "exFAT")
    readonly = bool(session.get("readonly", False))
    shadow = USER_SESSIONS_DIR / f"{identity}.shadow"

    existing_mp = _find_mount_for_session(session)
    if existing_mp:
        if open_finder:
            subprocess.run(["/usr/bin/open", existing_mp], check=False)
        return existing_mp

    _wait_http_ready(url)

    # Read-only mount (native macOS supports exFAT, NTFS, FAT32, FAT16 read-only out of the box!)
    if readonly:
        r = subprocess.run(
            [
                "/usr/bin/hdiutil", "attach",
                "-readonly", "-noautofsck", "-noverify", "-plist",
                "-imagekey", "diskimage-class=CRawDiskImage",
                "-insecurehttp", url,
            ],
            capture_output=True,
            timeout=60,
        )
        if r.returncode != 0:
            raise RuntimeError("只读挂载失败：" + r.stderr.decode(errors="replace").strip())
        info = plistlib.loads(r.stdout)
        mp = next((e["mount-point"] for e in info.get("system-entities", []) if e.get("mount-point")), None)
        if not mp:
            raise RuntimeError("交换区已解锁，但系统未能生成只读挂载点。")
        if open_finder:
            subprocess.run(["/usr/bin/open", mp], check=False)
        return mp

    # Read-write mount
    _detach_stale_for_shadow(shadow, url)
    if shadow.exists():
        shadow.chmod(0o600)

    if fs_type == "NTFS":
        return _mount_ntfs_rw(session, shadow, open_finder)

    # Native exFAT / FAT32 read-write mount
    r = subprocess.run(
        [
            "/usr/bin/hdiutil", "attach",
            "-shadow", str(shadow),
            "-noautofsck", "-noverify", "-plist",
            "-imagekey", "diskimage-class=CRawDiskImage",
            "-insecurehttp", url,
        ],
        capture_output=True,
        timeout=60,
    )
    if r.returncode != 0:
        raise RuntimeError("挂载交换区失败：" + r.stderr.decode(errors="replace").strip())
    info = plistlib.loads(r.stdout)
    mp = next((e["mount-point"] for e in info.get("system-entities", []) if e.get("mount-point")), None)
    if not mp:
        raise RuntimeError("交换区已解锁，但系统未能挂载它。")
    if shadow.exists():
        shadow.chmod(0o600)
    if open_finder:
        subprocess.run(["/usr/bin/open", mp], check=False)
    return mp


def _mount_ntfs_rw(session: dict, shadow: Path, open_finder: bool = True) -> str:
    from fs_layout import validate_ntfs

    prep = _rpc({"action": "prepare_mount_dir", "identity": session["identity"]})
    if not prep.get("ok"):
        raise RuntimeError(prep.get("error", "无法创建 NTFS 挂载目录"))
    mount_path = prep["ntfs_mount"]
    mp = Path(mount_path)
    if mp.is_mount():
        if open_finder:
            subprocess.run(["/usr/bin/open", mount_path], check=False)
        return mount_path

    img = next((i for i in _hdiutil_images() if i.get("image-path") == session["url"]), None)
    if img is None:
        r = subprocess.run(
            [
                "/usr/bin/hdiutil", "attach",
                "-nomount", "-shadow", str(shadow),
                "-noautofsck", "-noverify", "-plist",
                "-imagekey", "diskimage-class=CRawDiskImage",
                "-insecurehttp", session["url"],
            ],
            capture_output=True,
            timeout=60,
        )
        if r.returncode != 0:
            raise RuntimeError("创建 NTFS 虚拟设备失败：" + r.stderr.decode(errors="replace").strip())
        img = next((i for i in _hdiutil_images() if i.get("image-path") == session["url"]), None)

    if img is None or not img.get("writeable"):
        raise RuntimeError("NTFS 可写虚拟设备创建失败")
    devices = [e["dev-entry"] for e in img.get("system-entities", []) if e.get("dev-entry")]
    if len(devices) != 1:
        raise RuntimeError("NTFS 虚拟设备信息异常")
    dev_entry = devices[0]
    if shadow.exists():
        shadow.chmod(0o600)

    # Validate NTFS cleanliness before mounting RW
    try:
        validate_ntfs(dev_entry, NTFS_BIN_DIR)
    except Exception:
        subprocess.run(["/usr/bin/hdiutil", "detach", dev_entry], capture_output=True, timeout=30)
        raise

    ntfs3g = NTFS_BIN_DIR / "ntfs-3g"
    opts = (
        f"backend=fskit,local,windows_names,norecover,"
        f"uid={os.getuid()},gid={os.getgid()},umask=077,volname=安全交换区"
    )
    r = subprocess.run([str(ntfs3g), "-o", opts, dev_entry, mount_path], capture_output=True, text=True, timeout=60)
    deadline = time.monotonic() + 20
    if r.returncode == 0:
        while not mp.is_mount() and time.monotonic() < deadline:
            time.sleep(0.2)
    if r.returncode != 0 or not mp.is_mount():
        subprocess.run(["/usr/bin/hdiutil", "detach", dev_entry], capture_output=True, timeout=30)
        detail = (r.stderr or r.stdout or "").strip()[-400:]
        raise RuntimeError(
            "NTFS_FUSE_NEEDED:NTFS 读写挂载未完成。请在「系统设置 → 通用 → 登录项与扩展 → macFUSE」中启用两个文件系统扩展后重试"
            "（也可以先切换到「只读模式」直接打开查看和复制文件）。"
            + (f"\n详情：{detail}" if detail else "")
        )

    if open_finder:
        subprocess.run(["/usr/bin/open", mount_path], check=False)
    return mount_path


def cmd_status():
    res = _rpc({"action": "probe"}, timeout=20.0)
    if not res.get("ok"):
        return res
    for d in res.get("disks", []):
        sess = d.get("session")
        if sess:
            mp = _find_mount_for_session(sess)
            d["mount_path"] = mp
            shadow = USER_SESSIONS_DIR / f"{d['identity']}.shadow"
            d["shadow_bytes"] = shadow.stat().st_size if shadow.exists() else 0
        else:
            d["mount_path"] = None
            d["shadow_bytes"] = 0
    return res


def cmd_unlock(req: dict):
    identity = req["identity"]
    password = req.get("password", "")
    readonly = bool(req.get("readonly", False))
    res = _rpc({"action": "unlock", "identity": identity, "password": password, "readonly": readonly}, timeout=60.0)
    if not res.get("ok"):
        return res
    session = res["session"]
    try:
        mp = _mount_session(session, open_finder=True)
    except Exception as exc:
        # Cleanly close daemon session if mount failed so user can switch mode cleanly
        _rpc({"action": "close_session", "identity": identity, "eject": False}, timeout=30.0)
        return {"ok": False, "error": str(exc)}
    return {
        "ok": True,
        "mount_path": mp,
        "session": session,
        "recovered": bool(res.get("recovered", False)),
    }


def cmd_save(req: dict):
    identity = req["identity"]
    eject_usb = bool(req.get("eject", True))
    # Ensure backing image is attached if needed
    status = cmd_status()
    if not status.get("ok"):
        return status
    disk = next((d for d in status.get("disks", []) if d["identity"] == identity), None)
    if not disk or not disk.get("session"):
        return {"ok": False, "error": "未找到对应的已解锁交换区会话"}
    session = disk["session"]
    if session.get("readonly"):
        return cmd_close({"identity": identity, "eject": eject_usb})
    return _rpc({"action": "save_and_close", "identity": identity, "eject": eject_usb}, timeout=600.0)


def cmd_close(req: dict):
    identity = req["identity"]
    eject_usb = bool(req.get("eject", False))
    status = cmd_status()
    if status.get("ok"):
        disk = next((d for d in status.get("disks", []) if d["identity"] == identity), None)
        if disk and disk.get("session"):
            sess = disk["session"]
            if sess.get("filesystem") == "NTFS" and not sess.get("readonly"):
                mp = sess.get("ntfs_mount")
                if mp and Path(mp).is_mount():
                    subprocess.run(["/sbin/umount", mp], capture_output=True, timeout=30)
            for img in _hdiutil_images():
                if img.get("image-path") == sess.get("url"):
                    dev = next((e["dev-entry"] for e in img.get("system-entities", []) if e.get("dev-entry")), None)
                    if dev:
                        subprocess.run(["/usr/bin/hdiutil", "detach", dev], capture_output=True, timeout=30)
    return _rpc({"action": "close_session", "identity": identity, "eject": eject_usb}, timeout=60.0)


def cmd_open_finder(req: dict):
    path = req.get("path", "")
    if path and Path(path).exists():
        subprocess.run(["/usr/bin/open", path], check=False)
        return {"ok": True}
    return {"ok": False, "error": "挂载路径不存在，请先解锁或刷新状态。"}


def main():
    try:
        raw = sys.stdin.read().strip()
        req = json.loads(raw) if raw else {"cmd": "status"}
        cmd = req.get("cmd", "status")
        if cmd == "status":
            out = cmd_status()
        elif cmd == "unlock":
            out = cmd_unlock(req)
        elif cmd == "save":
            out = cmd_save(req)
        elif cmd == "close":
            out = cmd_close(req)
        elif cmd == "open_finder":
            out = cmd_open_finder(req)
        else:
            out = {"ok": False, "error": f"未知命令：{cmd}"}
    except Exception as exc:
        out = {"ok": False, "error": str(exc)}
    sys.stdout.write(json.dumps(out, ensure_ascii=False))
    sys.stdout.flush()


if __name__ == "__main__":
    main()
