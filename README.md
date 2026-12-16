# Sistem Tanda Tangan Digital Sekolah (Terpisah per Peran)

Proyek akhir keamanan siber berbasis Python + Flask dengan pemisahan hak akses (**Separation of Roles / Least Privilege**) menjadi **3 aplikasi web terpisah**:

| File | Peran / POV | Alamat Web |
| --- | --- | --- |
| `portal_siswa.py` | **Siswa / OSIS** (ajukan berkas, pantau status, unduh berkas ber-QR) | `http://127.0.0.1:5001` |
| `portal_penandatangan.py` | **Kepala Sekolah / Guru** (periksa ajuan, tandatangani & tempel QR, kelola kunci) | `http://127.0.0.1:5002` |
| `portal_verifikasi.py` | **Verifikator / Pemeriksa** (verifikasi keaslian berkas ber-QR) | `http://127.0.0.1:5003` |
| `portal_core.py` | Modul inti kriptografi (**RSA-3072 + RSA-PSS + SHA-256**) & penyimpanan bersama `data_portal/` | — |
| `jalankan_semua_portal.py` | Launcher opsional untuk menjalankan ketiga portal sekaligus dalam 1 terminal | `:5001`, `:5002`, `:5003` |

## Instalasi
```bash
pip install -r requirements.txt
```

## Cara Menjalankan

### Opsi A — Jalankan Sekaligus (1 Terminal)
```bash
python jalankan_semua_portal.py
```

### Opsi B — Jalankan Terpisah (3 Terminal)
```bash
# Terminal 1 (Siswa / OSIS)
python portal_siswa.py

# Terminal 2 (Kepala Sekolah / Guru)
python portal_penandatangan.py

# Terminal 3 (Verifikasi Berkas)
python portal_verifikasi.py
```

## Alur Demo
1. Buka **Portal Siswa** (`http://127.0.0.1:5001`) -> ajukan berkas proposal (`.pdf` / `.png` / `.jpg` / `.txt`).
2. Buka **Portal Kepsek / Guru** (`http://127.0.0.1:5002`) -> klik **Tandatangani & Tempel QR** -> masukkan password demo (`Kepsek#2026` untuk Kepala Sekolah, `Guru#2026` untuk Guru Penanggung Jawab).
3. Kembali ke **Portal Siswa** (`http://127.0.0.1:5001`) -> refresh -> status berubah **SUDAH DISAHKAN** -> unduh berkas ber-QR (`_disahkan.pdf`).
4. Buka **Portal Verifikasi** (`http://127.0.0.1:5003`) -> unggah berkas `_disahkan.pdf` dan pilih pejabat penandatangan -> hasil **VALID** (dan otomatis **TIDAK VALID** jika berkas diubah atau kunci publik salah).
