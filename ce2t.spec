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

from PyInstaller.utils.hooks import collect_submodules


a = Analysis(
    ["src/ce2t/__main__.py"],
    pathex=["src"],
    # Worker modules are launched by name ("-m ce2t.<module>"), so no import
    # statement leads the analysis to them.
    hiddenimports=collect_submodules("ce2t"),
)
pyz = PYZ(a.pure)
# Ctrl+C in a terminal already reaches the Python process, which shares the bootloader's
# process group. A bootloader that also forwards it delivers the interrupt twice, and the
# second one lands outside the shell's handler.
exe = EXE(
    pyz, a.scripts, a.binaries, a.datas, name="ce2t", console=True,
    bootloader_ignore_signals=True,
)
