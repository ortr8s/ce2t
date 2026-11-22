# PyInstaller spec for a single-file ce2t binary.
#
# Build with ./build.sh (Linux) or build.ps1 (Windows), which run:
#
#   python -m pip install -e ".[build]"
#   python -m PyInstaller --clean --noconfirm ce2t.spec   # dist/ce2t (dist/ce2t.exe on Windows)
#   python -m staticx dist/ce2t dist/ce2t-static          # Linux only: drop the glibc dependency
#
# "python -m" keeps the build on this environment's PyInstaller, whatever "pyinstaller" on
# PATH points to.
#

from PyInstaller.utils.hooks import check_requirement, collect_submodules

a = Analysis(
    ["src/ce2t/__main__.py"],
    pathex=["src"],
    # LDAP uses Impacket; do not bundle ldap3's optional native Kerberos backends.
    # pycparser 3 no longer uses the PLY tables requested by the upstream hook.
    excludes=["gssapi", "winkerberos"] + (
        ["pycparser.lextab", "pycparser.yacctab"]
        if check_requirement("pycparser >= 3") else []
    ),
    # Worker modules are launched by name ("-m ce2t.<module>"), so no import
    # statement leads the analysis to them.
    hiddenimports=collect_submodules("ce2t"),
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, a.binaries, a.datas, name="ce2t", console=True,
    bootloader_ignore_signals=True,
)
