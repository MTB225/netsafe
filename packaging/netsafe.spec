# PyInstaller recipe for the lean desktop app. Run through build.ps1.
import re
from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules

HERE = Path(SPECPATH)
ROOT = HERE.parent

a = Analysis(
    [str(HERE / "app_entry.py")],
    pathex=[str(ROOT), str(ROOT / "frontend")],
    binaries=[],
    datas=[
        (str(HERE / "build" / "model"), "model"),
        (str(ROOT / "nips" / "rules.json"), "nips"),
        (str(ROOT / "frontend" / "fonts"), "fonts"),
        (str(ROOT / "frontend" / "netsafe_icon.png"), "."),
        (str(HERE / "THIRD-PARTY.txt"), "."),
    ],
    hiddenimports=["backend.__main__", "main", "pydivert"] + collect_submodules("cicflowmeter")
                  + [m for m in collect_submodules("uvicorn") if "reload" not in m],
    runtime_hooks=[str(HERE / "scipy_shim.py")],
    excludes=["torch", "sklearn", "scipy", "pandas", "onnx", "matplotlib", "lightgbm", "joblib", "IPython", "tkinter",
              "viz", "train", "pydivert.tests", "pytest", "setuptools", "pip", "numpy.f2py", "numpy.testing",
              "onnxruntime.tools", "onnxruntime.transformers", "onnxruntime.quantization",
              "PySide6.QtNetwork", "PySide6.QtQml", "PySide6.QtQuick", "PySide6.QtSvg", "PySide6.QtOpenGL"],
)

# Qt parts the UI does not use: software OpenGL, QML, PDF, network, translations, image formats, extra platforms
DROP = re.compile(r"(opengl32sw|Qt6(Network|Qml|Quick|Pdf|Svg|OpenGL|VirtualKeyboard)\w*|D3DCompiler\w*)\.dll$"
                  r"|[\\/]translations[\\/]|[\\/]plugins[\\/](imageformats|iconengines|networkinformation|tls|generic|"
                  r"platforminputcontexts)[\\/]|[\\/]plugins[\\/]platforms[\\/](?!qwindows)", re.I)
a.binaries = [b for b in a.binaries if not DROP.search(b[0])]
a.datas = [d for d in a.datas if not DROP.search(d[0])]

# WinDivert (inline blocking): the dll and its driver must sit side by side
import pydivert
wd = Path(pydivert.__file__).parent / "windivert_dll"
have = {Path(t[0]).name.lower() for t in a.binaries + a.datas}
for f in ("WinDivert64.dll", "WinDivert64.sys"):
    if f.lower() not in have:
        a.datas.append((f"pydivert/windivert_dll/{f}", str(wd / f), "DATA"))

pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="NetSafe", console=False, upx=False,
          icon=str(HERE / "build" / "netsafe.ico"), uac_admin=True)      # capture and blocking need administrator
coll = COLLECT(exe, a.binaries, a.datas, name="NetSafe", upx=False)
