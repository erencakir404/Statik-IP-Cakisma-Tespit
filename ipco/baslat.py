"""Masaüstü başlatıcı: paneli yalnızca bu bilgisayarda (127.0.0.1) açar ve
tarayıcıyı başlatır. Konsol penceresi olmadan (pythonw) da çalışır; panelin
üst menüsündeki "Kapat" bağlantısı sunucuyu durdurur.

Ekipçe kullanmak için: `ipco web --host 0.0.0.0` ve IPCO_PAROLA ile parola.
"""
import socket
import sys
import threading
import time
import urllib.request
import webbrowser

PORT = 8080


def _calisiyor_mu(port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/saglik", timeout=1) as y:
            return b"surum" in y.read()
    except Exception:
        return False


def _port_bos_mu(port: int) -> bool:
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


def main():
    # Zaten açıksa ikinci kopyayı başlatma, sadece tarayıcıyı aç
    if _calisiyor_mu(PORT):
        webbrowser.open(f"http://127.0.0.1:{PORT}")
        return 0
    port = next((p for p in range(PORT, PORT + 20) if _port_bos_mu(p)), 0)

    import uvicorn
    from .db import Veritabani
    from .web.app import uygulama_olustur

    app = uygulama_olustur(Veritabani())
    sunucu = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    app.state.kapat = lambda: setattr(sunucu, "should_exit", True)

    adres = f"http://127.0.0.1:{port}"
    if sys.stdout:
        print("IP Çakışma Önleyici çalışıyor:", adres)
        print("Kapatmak için paneldeki 'Kapat' bağlantısını ya da bu pencereyi kullanın.")

    def tarayiciyi_ac():
        for _ in range(50):
            if _calisiyor_mu(port):
                break
            time.sleep(0.2)
        webbrowser.open(adres)

    threading.Thread(target=tarayiciyi_ac, daemon=True).start()
    sunucu.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
