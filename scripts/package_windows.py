"""Build a standalone Windows x64 executable from a Python 3.11 environment."""
from pathlib import Path
import hashlib
import os
import subprocess
import sys
import tempfile
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
BASE = Path(sys.base_prefix)
SITE = Path(sys.prefix) / "Lib/site-packages"
OUTPUT = ROOT / ".local/SecureCheck.exe"
COMPILER = Path(os.environ["WINDIR"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
WINDOW_OPTIONS = ["/win32manifest:" + str(ROOT / "desktop/SecureCheck.manifest"),
                  "/win32icon:" + str(ROOT / "desktop/SecureCheck.ico")]
SDK = ROOT / ".local/webview2.zip"
SDK_URL = ("https://api.nuget.org/v3-flatcontainer/microsoft.web.webview2/"
           "1.0.3650.58/microsoft.web.webview2.1.0.3650.58.nupkg")
SDK_HASH = "911a472128c82ac8baa0c486c23342cc9dd6e7dc50d754e676726642ca065c60"


def build_window(archive):
    if not SDK.exists():
        urllib.request.urlretrieve(SDK_URL, SDK)
    if hashlib.sha256(SDK.read_bytes()).hexdigest() != SDK_HASH:
        raise SystemExit("WebView2 SDK checksum mismatch")
    with tempfile.TemporaryDirectory() as folder, zipfile.ZipFile(SDK) as sdk:
        target = Path(folder)
        references = []
        for name in ("Core", "WinForms"):
            dll = f"Microsoft.Web.WebView2.{name}.dll"
            (target / dll).write_bytes(sdk.read("lib/net462/" + dll))
            references.append("/reference:" + str(target / dll))
            archive.write(target / dll, dll)
        archive.writestr("WebView2Loader.dll", sdk.read("runtimes/win-x64/native/WebView2Loader.dll"))
        for name in ("LICENSE.txt", "NOTICE.txt"):
            archive.writestr("WebView2-" + name, sdk.read(name))
        output = target / "SecureCheck.exe"
        subprocess.run([COMPILER, "/nologo", "/target:winexe", "/platform:x64",
                        *WINDOW_OPTIONS,
                        "/reference:System.Windows.Forms.dll", "/reference:System.Drawing.dll",
                        *references, "/out:" + str(output), ROOT / "desktop/SecureCheck.cs"], check=True)
        archive.write(output, output.name)


def include(archive, path, prefix):
    for file in path.rglob("*"):
        if file.is_file() and "__pycache__" not in file.parts and file.suffix != ".pyc":
            archive.write(file, prefix / file.relative_to(path))


def main():
    if sys.platform != "win32" or sys.version_info[:2] != (3, 11) or sys.maxsize < 2**32:
        raise SystemExit("Use Python 3.11 on Windows x64")
    if not (ROOT / "frontend/desktop-dist/index.html").exists():
        raise SystemExit("Build the desktop frontend first")
    OUTPUT.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as folder:
        payload = Path(folder) / "payload.zip"
        with zipfile.ZipFile(payload, "w", zipfile.ZIP_DEFLATED) as archive:
            package(archive)
        subprocess.run([COMPILER, "/nologo", "/target:winexe", "/platform:x64",
                        *WINDOW_OPTIONS,
                        "/reference:System.Windows.Forms.dll", "/reference:System.IO.Compression.dll",
                        "/reference:System.IO.Compression.FileSystem.dll",
                        "/resource:" + str(payload) + ",SecureCheck.payload",
                        "/out:" + str(OUTPUT), ROOT / "desktop/Launcher.cs"], check=True)
    print(OUTPUT)


def package(archive):
    build_window(archive)
    for name in ("python.exe", "python311.dll", "python3.dll", "LICENSE.txt",
                 "vcruntime140.dll", "vcruntime140_1.dll"):
        archive.write(BASE / name, "runtime/" + name)
    for directory in ("Lib", "DLLs"):
        for item in (BASE / directory).iterdir():
            if item.name in {"site-packages", "ensurepip", "idlelib", "lib2to3", "tkinter",
                             "turtledemo", "venv", "pydoc_data", "distutils", "unittest"}:
                continue
            target = Path("runtime") / directory / item.name
            if item.is_dir():
                include(archive, item, target)
            elif item.suffix != ".pyc":
                archive.write(item, target)
    for name in ("fastapi", "starlette", "anyio", "annotated_doc", "annotated_types",
                 "pydantic", "pydantic_core", "typing_inspection", "typing_extensions",
                 "uvicorn", "click", "colorama", "h11", "idna", "dns", "dnspython", "certifi"):
        for item in SITE.glob(name + "*"):
            if item.name not in (name, name + ".py") and not item.name.startswith(name + "-"):
                continue
            target = Path("runtime/Lib/site-packages") / item.name
            if item.is_dir():
                include(archive, item, target)
            elif item.suffix == ".py":
                archive.write(item, target)
    for path in (ROOT / "app/services").glob("*.py"):
        if path.name != "scan_storage.py":
            archive.write(path, path.relative_to(ROOT))
    for name in ("app/desktop.py", "app/models/scan.py", "README.md",
                 "docs/windows.png", "docs/windows-report.png"):
        archive.write(ROOT / name, name)
    include(archive, ROOT / "frontend/desktop-dist", Path("frontend/desktop-dist"))


if __name__ == "__main__":
    main()
