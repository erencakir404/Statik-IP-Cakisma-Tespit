"""Çift tıklayarak başlatın (Windows'ta Python ile açılır, konsol penceresi açılmaz).

Neden .bat değil? Windows 11 "Akıllı Uygulama Denetimi" (Smart App Control)
internetten indirilen imzasız .bat/.exe dosyalarını engeller. Bu dosya ise
Microsoft imzalı Python yorumlayıcısı tarafından okunur.

İlk açılışta gerekli paketler kullanıcı hesabına kurulur (bir kaç dakika).
"""
import os
import subprocess
import sys
import traceback

KLASOR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, KLASOR)


def mesaj(baslik, metin, hata=False):
    try:
        import tkinter as tk
        from tkinter import messagebox
        kok = tk.Tk()
        kok.withdraw()
        (messagebox.showerror if hata else messagebox.showinfo)(baslik, metin)
        kok.destroy()
    except Exception:
        pass


def bagimliliklar_tamam():
    try:
        import fastapi, uvicorn, jinja2, openpyxl, psutil, scapy  # noqa: F401
        return True
    except ImportError:
        return False


def kur():
    python = sys.executable
    konsol = os.path.join(os.path.dirname(python), "python.exe")
    if os.path.exists(konsol):
        python = konsol
    mesaj("IP Çakışma Önleyici", "İlk kurulum yapılacak. Gerekli paketler indirilecek, bu bir kaç dakika "
          "sürebilir.\n\nTamam'a basın ve bekleyin; bitince panel tarayıcıda açılacak.")
    r = subprocess.run([python, "-m", "pip", "install", "--user", "--disable-pip-version-check", "-e", KLASOR],
                       capture_output=True, text=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if r.returncode != 0:
        mesaj("Kurulum başarısız", (r.stderr or r.stdout)[-1500:], hata=True)
        sys.exit(1)
    import site
    import importlib
    importlib.invalidate_caches()
    kullanici = site.getusersitepackages()
    if kullanici not in sys.path:
        sys.path.append(kullanici)


try:
    if not bagimliliklar_tamam():
        kur()
    from ipco.baslat import main
    main()
except SystemExit:
    raise
except Exception:
    mesaj("IP Çakışma Önleyici — hata", traceback.format_exc()[-1500:], hata=True)
