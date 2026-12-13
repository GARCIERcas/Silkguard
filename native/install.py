"""Register the scanner for one unpacked Chrome extension ID, current user only."""
import argparse
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import sys

from host import scan

NAME = "org.silkguard.scanner"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("extension_id")
    parser.add_argument("--downloads", type=Path, default=Path.home() / "Downloads")
    parser.add_argument("--scanner", default=shutil.which("clamscan"))
    parser.add_argument("--amsi", action="store_true", help="Use the Windows AMSI provider instead of ClamAV")
    parser.add_argument("--quarantine", action="store_true", help="Move positively detected downloads into quarantine")
    parser.add_argument("--database", type=Path, help="Local ClamAV database directory")
    parser.add_argument("--chromium", action="store_true", help="Register for Chromium instead of Chrome")
    args = parser.parse_args()
    if not re.fullmatch("[a-p]{32}", args.extension_id):
        parser.error("Use the 32-letter ID from chrome://extensions")
    if args.amsi and os.name != "nt":
        parser.error("AMSI requires Windows")
    if not args.amsi and (not args.scanner or not Path(args.scanner).is_file()):
        parser.error("Install ClamAV first or specify --scanner with the path to clamscan")
    root = args.downloads.expanduser().resolve(strict=True)
    if not root.is_dir() or root in (Path.home(), Path(root.anchor)):
        parser.error("Choose a dedicated local downloads directory")
    config = dict(origin="chrome-extension://" + args.extension_id + "/", directory=str(root),
                  amsi=args.amsi, quarantine=args.quarantine,
                  scanner=None if args.amsi else str(Path(args.scanner).resolve(strict=True)),
                  database=str(args.database.resolve(strict=True)) if args.database else None)
    if scan({"op": "status"}, config) != "ready":
        parser.error("Scanner self-test failed. Check your antivirus provider and database.")
    os.umask(0o077)
    directory = Path.home() / ".silkguard" / "scanner"
    if directory.resolve().is_relative_to(root):
        parser.error("The scanner must be outside the downloads directory")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    shutil.copyfile(Path(__file__).with_name("host.py"), directory / "host.py")
    (directory / "config.json").write_text(json.dumps(config), encoding="utf-8")
    if os.name == "nt":
        launcher = directory / "scan.cmd"
        launcher.write_text('@echo off\n"' + sys.executable.replace("%", "%%") +
                            '" -I "%~dp0host.py" "%~1"\n', encoding="mbcs")
        manifest = directory / (NAME + ".json")
    else:
        launcher = directory / "scan"
        launcher.write_text("#!/bin/sh\nexec " + shlex.quote(sys.executable) + " -I " +
                            shlex.quote(str(directory / "host.py")) + ' "$1"\n', encoding="utf-8")
        launcher.chmod(0o700)
        if sys.platform == "darwin":
            base = Path.home() / "Library/Application Support" / ("Chromium" if args.chromium else "Google/Chrome")
        else:
            base = Path.home() / ".config" / ("chromium" if args.chromium else "google-chrome")
        manifest = base / "NativeMessagingHosts" / (NAME + ".json")
        manifest.parent.mkdir(parents=True, exist_ok=True)
    manifest.write_text(json.dumps(dict(name=NAME, description="Silkguard ClamAV scanner",
                                        path=str(launcher), type="stdio", allowed_origins=[config["origin"]]),
                                   indent=2), encoding="utf-8")
    if os.name == "nt":
        import winreg
        vendor = "Chromium" if args.chromium else r"Google\Chrome"
        key = "Software\\" + vendor + "\\NativeMessagingHosts\\" + NAME
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key) as handle:
            winreg.SetValueEx(handle, "", 0, winreg.REG_SZ, str(manifest))
    print("Registered", manifest)


if __name__ == "__main__":
    main()
