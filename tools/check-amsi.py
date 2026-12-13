"""Exercise the actual Windows provider with inert text, simulate a positive verdict in a temporary directory."""
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
from unittest.mock import patch


def run():
    with tempfile.TemporaryDirectory() as work:
        root = Path(work).resolve()
        downloads = root / "Downloads"
        downloads.mkdir()
        script = root / "host.py"
        shutil.copyfile(Path(__file__).resolve().parents[1] / "native/host.py", script)
        origin = "chrome-extension://" + "a" * 32 + "/"
        config = dict(origin=origin, directory=str(downloads), scanner=None, amsi=True, quarantine=True)
        (root / "config.json").write_text(json.dumps(config), encoding="utf-8")
        sample = downloads / "report.txt"
        sample.write_bytes(b"Registration test. Ordinary document.")
        message = dict(op="scan", path=str(sample))

        def send(request):
            data = json.dumps(request).encode()
            result = subprocess.run([sys.executable, "-I", str(script), origin],
                                    input=struct.pack("=I", len(data)) + data,
                                    stdout=subprocess.PIPE, check=True, timeout=30)
            assert len(result.stdout) - 4 == struct.unpack("=I", result.stdout[:4])[0]
            return json.loads(result.stdout[4:])["status"]

        if sys.platform == "win32":
            assert send(dict(op="status")) == "ready"
            assert send(message) == "clean"
            print("AMSI native messaging and clean file OK")
        assert send(dict(op="scan", path=str(script))) == "rejected"
        spec = importlib.util.spec_from_file_location("test_host", script)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with patch.object(module, "windows_scan", return_value="infected"):
            assert module.scan(message, dict(config, quarantine=False)) == "infected"
            assert sample.exists()
            assert module.scan(message, config) == "quarantined"
            assert not sample.exists()
            quarantined, = (root / "quarantine").glob("*.blocked")
            assert quarantined.read_bytes() == b"Registration test. Ordinary document."
        print("Simulated positive verdict, quarantine opt-in and directory checks OK")


if __name__ == "__main__":
    run()
