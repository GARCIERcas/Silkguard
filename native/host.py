"""One Chrome native-messaging request. Scan a regular file with ClamAV or Windows AMSI."""
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import uuid

MAX_BYTES = 64 * 1024 * 1024


def windows_scan(data, name):
    """Scan only through the system AMSI provider. An API error is never a clean verdict."""
    if os.name != "nt":
        return "error"
    import ctypes as c
    api = c.WinDLL("amsi.dll", winmode=0x800)  # LOAD_LIBRARY_SEARCH_SYSTEM32
    api.AmsiInitialize.argtypes = [c.c_wchar_p, c.POINTER(c.c_void_p)]
    api.AmsiScanBuffer.argtypes = [c.c_void_p, c.c_void_p, c.c_ulong, c.c_wchar_p,
                                   c.c_void_p, c.POINTER(c.c_uint)]
    api.AmsiUninitialize.argtypes = [c.c_void_p]
    api.AmsiUninitialize.restype = None
    context = c.c_void_p()
    if api.AmsiInitialize("Silkguard", c.byref(context)) != 0:
        return "error"
    try:
        result = c.c_uint()
        if api.AmsiScanBuffer(context, data, len(data), name, None, c.byref(result)) != 0:
            return "error"
        if 0x4000 <= result.value <= 0x4fff:
            return "error"  # administrative block, not a confirmed infection
        return "infected" if result.value >= 0x8000 else "clean"
    finally:
        api.AmsiUninitialize(context)


def scan(message, config):
    amsi = config.get("amsi", False)
    if amsi and message.get("op") == "status":
        return "ready" if windows_scan(b"Silkguard scanner check", "check.txt") == "clean" else "error"
    command = [config.get("scanner"), "--no-summary", "--infected", "--max-filesize=64M",
               "--max-scansize=128M", "--max-recursion=8", "--alert-exceeds-max=yes"]
    if config.get("database"):
        command.append("--database=" + config["database"])
    # The scanner receives no filename or flags from a webpage.
    command.append("-")
    if message.get("op") == "status":
        result = subprocess.run(command, input=b"Silkguard scanner check", timeout=45,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return "ready" if result.returncode == 0 else "error"
    if message.get("op") != "scan" or not isinstance(message.get("path"), str):
        return "rejected"

    root = Path(config["directory"]).resolve(strict=True)
    file = Path(message["path"])
    if not file.is_absolute() or ".." in file.parts or not file.is_relative_to(root):
        return "rejected"
    if os.name == "nt" and ":" in str(file.relative_to(root)):
        return "rejected"
    if file.is_symlink() or file.resolve(strict=True) != file:
        return "rejected"
    meta = file.stat()
    if not stat.S_ISREG(meta.st_mode) or meta.st_size > MAX_BYTES or meta.st_nlink != 1:
        return "rejected"
    with file.open("rb") as stream:
        actual = os.fstat(stream.fileno())
        if not os.path.samestat(meta, actual) or actual.st_size != meta.st_size:
            return "rejected"
        if amsi:
            data = stream.read(MAX_BYTES + 1)
            if len(data) != meta.st_size:
                return "error"
            status = windows_scan(data, file.name) if data else "clean"
        else:
            result = subprocess.run(command, stdin=stream, timeout=90,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            status = {0: "clean", 1: "infected"}.get(result.returncode, "error")
    current = file.lstat()
    if (not os.path.samestat(meta, current) or current.st_size != meta.st_size
            or current.st_mtime_ns != meta.st_mtime_ns or current.st_nlink != 1
            or file.resolve(strict=True) != file):
        return "error"
    if status != "infected" or not config.get("quarantine"):
        return status
    # Opt-in, same-filesystem move only. No path supplied by the extension.
    vault = Path(__file__).resolve().parent / "quarantine"
    try:
        vault.mkdir(mode=0o700, exist_ok=True)
        if vault.resolve(strict=True) != vault or vault.is_relative_to(root):
            return status
        target = vault / (uuid.uuid4().hex + ".blocked")
        file.rename(target)
        return "quarantined"
    except OSError:
        return status


def main():
    if os.name == "nt":
        import msvcrt
        for stream in (sys.stdin, sys.stdout):
            msvcrt.setmode(stream.fileno(), os.O_BINARY)
    status = "error"
    try:
        config = json.loads(Path(__file__).with_name("config.json").read_text(encoding="utf-8"))
        if sys.argv[1] != config["origin"]:
            return
        size, = struct.unpack("=I", sys.stdin.buffer.read(4))
        if not 0 < size <= 32768:
            return
        message = json.loads(sys.stdin.buffer.read(size))
        if isinstance(message, dict):
            status = scan(message, config)
    except (OSError, TypeError, ValueError, KeyError, IndexError, struct.error, subprocess.SubprocessError):
        pass
    data = json.dumps({"status": status}).encode("utf-8")
    sys.stdout.buffer.write(struct.pack("=I", len(data)) + data)
    sys.stdout.buffer.flush()


if __name__ == "__main__":
    main()
