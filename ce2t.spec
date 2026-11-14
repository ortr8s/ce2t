# PyInstaller spec for a single-file ce2t binary.
#
#   python -m pip install -e ".[build]"
#   python -m PyInstaller --clean --noconfirm ce2t.spec   # dist/ce2t (dist/ce2t.exe on Windows)
#   python -m staticx dist/ce2t dist/ce2t-static          # Linux only: drop the glibc dependency
#
# "python -m" keeps the build on this environment's PyInstaller, whatever "pyinstaller" on
# PATH points to.
#
# PyInstaller does not cross-compile: build on the platform the binary targets.
from PyInstaller.utils.hooks import collect_submodules

a = Analysis(
    ["src/ce2t/__main__.py"],
    pathex=["src"],
    # Worker modules are launched by name ("-m ce2t.<module>"), so no import
    # statement leads the analysis to them.
    hiddenimports=collect_submodules("ce2t"),
)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, a.binaries, a.datas, name="ce2t", console=True)
