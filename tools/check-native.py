"""Integration test using ClamAV and a benign temporary signature, no system changes."""
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile


def run():
    scanner = shutil.which("clamscan")
    if not scanner:
        raise SystemExit("Install clamscan and add it to PATH first.")
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        downloads = root / "Downloads"
        downloads.mkdir()
        marker = b"Silkguard scanner integration test. This is a harmless document, not malware."
        db = root / "test.hdb"
        db.write_text(f"{hashlib.md5(marker).hexdigest()}:{len(marker)}:Silkguard.TestMarker\n", encoding="ascii")
        origin = "chrome-extension://" + "a" * 32 + "/"
        config = dict(origin=origin, directory=str(downloads.resolve()), scanner=scanner, database=str(db))
        (root / "config.json").write_text(json.dumps(config), encoding="utf-8")
        suffix = ".exe" if sys.platform == "win32" else ""
        script = root / ("silkguard-host" + suffix)
        binary = Path(sys.argv[1]) if len(sys.argv) > 1 else (
            Path(__file__).resolve().parents[1] / "native/target/release" / ("silkguard-scanner" + suffix))
        shutil.copy(binary, script)

        def send(message, caller=origin):
            body = json.dumps(message).encode()
            response = subprocess.run([str(script), caller],
                                      input=struct.pack("=I", len(body)) + body,
                                      stdout=subprocess.PIPE, check=True, timeout=30).stdout
            if not response:
                return None
            assert len(response) - 4 == struct.unpack("=I", response[:4])[0]
            return json.loads(response[4:])["status"]

        def scan(path):
            return send(dict(op="scan", path=str(path)))

        assert send(dict(op="status")) == "ready"
        assert send(dict(op="status"), "https://example.test/") is None
        assert scan(db) == "rejected"
        assert scan(downloads / ".." / "test.hdb") == "rejected"
        clean = downloads / "report.txt"
        clean.write_text("ordinary text", encoding="ascii")
        assert scan(clean) == "clean"
        flagged = downloads / "fixture.txt"
        flagged.write_bytes(marker)
        assert scan(flagged) == "infected"
        archive = downloads / "fixture.zip"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("file.txt", marker)
        assert scan(archive) == "infected"
        assert flagged.read_bytes() == marker
        config["quarantine"] = True
        (root / "config.json").write_text(json.dumps(config), encoding="utf-8")
        assert scan(flagged) == "quarantined"
        assert not flagged.exists()
        assert next((root / "quarantine").glob("*.blocked")).read_bytes() == marker
        print("Native messaging, scope checks and ClamAV file and archive tests passed")


if __name__ == "__main__":
    run()
