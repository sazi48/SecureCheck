"""Build a portable x64 ZIP from a Windows Python 3.11 virtual environment."""
from pathlib import Path
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
BASE = Path(sys.base_prefix)
SITE = Path(sys.prefix) / "Lib/site-packages"
OUTPUT = ROOT / ".local/SecureCheck-Windows-x64.zip"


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
    with zipfile.ZipFile(OUTPUT, "w", zipfile.ZIP_DEFLATED) as archive:
        for name in ("python.exe", "python311.dll", "python3.dll", "LICENSE.txt",
                     "vcruntime140.dll", "vcruntime140_1.dll"):
            archive.write(BASE / name, "runtime/" + name)
        for directory in ("Lib", "DLLs"):
            for item in (BASE / directory).iterdir():
                if item.name == "site-packages":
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
        archive.writestr("SecureCheck.cmd", '@echo off\r\ncd /d "%~dp0"\r\n'
                         'runtime\\python.exe -E -s -B -m app.desktop\r\nif errorlevel 1 pause\r\n')
    print(OUTPUT)


if __name__ == "__main__":
    main()
