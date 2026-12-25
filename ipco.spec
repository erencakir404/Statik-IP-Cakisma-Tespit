# -*- mode: python ; coding: utf-8 -*-
# Windows .exe üretimi: pyinstaller ipco.spec  (GitHub Actions bunu otomatik yapar)
from PyInstaller.utils.hooks import collect_submodules

a = Analysis(
    ['ipco/baslat.py'],
    pathex=['.'],
    datas=[('ipco/web/templates', 'ipco/web/templates'),
           ('ipco/web/static', 'ipco/web/static'),
           ('ipco/core/oui_cekirdek.csv', 'ipco/core')],
    hiddenimports=collect_submodules('ipco') + collect_submodules('uvicorn') + ['scapy.all'],
)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, a.binaries, a.datas, [],
          name='IPCakismaOnleyici', console=True, upx=False)
