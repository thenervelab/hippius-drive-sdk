# PyInstaller spec for the frozen `hippius-drive` release binary (one directory, not one file).
#
# Build from the repository root, in an environment synced with the `freeze` group and
# no extra (release.yml does exactly this). hippius-drive never signs in with an access key,
# so the `login` extra (sr25519, coincurve, pycryptodome) is not bundled:
#
#     uv sync --frozen --no-default-groups --group freeze
#     uv run --no-sync pyinstaller --noconfirm --clean packaging/hippius-drive.spec
#
# Output: dist/hippius-drive/{hippius-drive, _internal/}. packaging/package.sh turns that into
# the release tarball. One directory rather than one file: a onefile binary unpacks itself
# to a temporary directory on every start, which costs the cold start an agent pays on
# every call, and leaves files behind when it is killed.
#
# PyInstaller executes this file with Analysis, PYZ, EXE, COLLECT, SPECPATH and workpath
# predefined; it is not an importable module.

from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

# The console entry point the binary runs, as `module:function`: the hippius extension
# contract command (pyproject's `hippius-drive` script).
ENTRY = "hippius_drive.ext.cli:run"

# The executable's name, which is also the program name click prints in --help.
NAME = "hippius-drive"

root = Path(SPECPATH).parent
module, function = ENTRY.split(":")

# PyInstaller needs a script, not an entry point, so a three-line launcher is written into
# the build directory. Generated rather than committed so ENTRY stays the single place
# that names the entry point.
launcher = Path(workpath) / f"{NAME.replace('-', '_')}_launcher.py"
launcher.parent.mkdir(parents=True, exist_ok=True)
launcher.write_text(
    f"import sys\nfrom {module} import {function}\nsys.exit({function}())\n",
    encoding="utf-8",
)

# The `mnemonic` package reads its BIP39 wordlists (mnemonic/wordlist/*.txt) from disk at
# run time; import analysis sees only the code, so the data files are collected by name.
datas = collect_data_files("mnemonic")

hiddenimports = [
    # Every SDK module, including those imported inside functions, but not the access-key
    # wallet: it needs the login extra, which is not installed, and hippius-drive never
    # reaches it (hippius_drive.auth imports it only inside login()).
    *collect_submodules("hippius_drive", filter=lambda name: name != "hippius_drive.crypto.wallet"),
    # argon2-cffi and pynacl load their compiled cffi modules through the cffi runtime.
    "_cffi_backend",
]

a = Analysis(
    [str(launcher)],
    pathex=[str(root)],
    datas=datas,
    hiddenimports=hiddenimports,
    # Standard-library pieces a CLI never touches, and the login extra should it be
    # installed in the build environment anyway.
    excludes=[
        "tkinter",
        "_tkinter",
        "unittest",
        "pydoc_data",
        "lib2to3",
        "idlelib",
        "hippius_drive.crypto.wallet",
        "sr25519",
        "coincurve",
        "Crypto",
    ],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name=NAME,
    console=True,
    # No UPX: compressed shared libraries cost start-up time and trip antivirus heuristics.
    upx=False,
    strip=False,
    # Native runners only: the bundle's architecture is the runner's.
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name=NAME,
)
