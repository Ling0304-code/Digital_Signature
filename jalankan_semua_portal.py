#!/usr/bin/env python3
"""
Launcher Opsional: Menjalankan Ketiga Portal Secara Bersamaan
- http://127.0.0.1:5001 -> Portal Siswa / OSIS
- http://127.0.0.1:5002 -> Portal Kepala Sekolah / Guru Penanggung Jawab
- http://127.0.0.1:5003 -> Portal Verifikasi Keaslian Berkas
"""

from __future__ import annotations

import threading
import time

from werkzeug.serving import make_server

import portal_penandatangan
import portal_siswa
import portal_verifikasi


def main() -> None:
    servers = [
        ("Portal Siswa / OSIS", "127.0.0.1", 5001, portal_siswa.app),
        ("Portal Kepsek / Guru", "127.0.0.1", 5002, portal_penandatangan.app),
        ("Portal Verifikasi", "127.0.0.1", 5003, portal_verifikasi.app),
    ]

    aktif = []
    for nama, host, port, wsgi_app in servers:
        srv = make_server(host, port, wsgi_app, threaded=True)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        aktif.append(srv)
        print(f"  [AKTIF] {nama:<22} -> http://{host}:{port}")

    print("\nTekan Ctrl+C untuk menghentikan semua portal.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nMenghentikan semua portal...")
        for srv in aktif:
            srv.shutdown()


if __name__ == "__main__":
    main()
