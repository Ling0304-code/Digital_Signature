#!/usr/bin/env python3
"""
Sistem Tanda Tangan Digital - Pengesahan Berkas Kegiatan Sekolah (Single-File)
=============================================================================
Skema Kriptografi:
- RSA-3072 (kriptografi asimetris: Kunci Privat penandatangan & Kunci Publik verifikator)
- RSA-PSS + MGF1(SHA-256) dengan salt maksimal
- SHA-256 untuk integritas berkas & fingerprint kunci publik
- PKCS#8 terenkripsi password untuk melindungi kunci privat

Aksi Utama:
1. Buat Pasangan Kunci (genkey) : untuk Kepala Sekolah / Guru Penanggung Jawab
2. Tandatangani Berkas (sign)   : menghasilkan sertifikat <berkas>.sig.json
3. Verifikasi Berkas   (verify) : memeriksa keaslian & keutuhan berkas (VALID / TIDAK VALID)

Cara Pakai:
    python ttd_digital_sekolah.py                # Buka GUI Desktop (otomatis fallback ke CLI jika tanpa display)
    python ttd_digital_sekolah.py cli            # Menu interaktif di terminal
    python ttd_digital_sekolah.py demo           # Jalankan simulasi alur OSIS + 3 uji serangan
    python ttd_digital_sekolah.py genkey --nama "Kepala Sekolah"
    python ttd_digital_sekolah.py sign proposal.pdf --kunci keys/kepala_sekolah_private.pem --nama "Drs. Budi" --jabatan "Kepala Sekolah"
    python ttd_digital_sekolah.py verify proposal.pdf --publik keys/kepala_sekolah_public.pem
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import os
import re
import sys
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

# ==============================================================================
# KONSTANTA & KONFIGURASI
# ==============================================================================
WIB = timezone(timedelta(hours=7))
VERSI_FORMAT = "1.0"
ALGORITMA = "RSA-3072/PSS/SHA-256"
UKURAN_KUNCI_RSA = 3072
EKSTENSI_TTD = ".sig.json"
FOLDER_KUNCI_DEFAULT = "keys"
MIN_PANJANG_PASSWORD = 8


# ==============================================================================
# BAGIAN 1: MODUL INTI KRIPTOGRAFI
# ==============================================================================
@dataclass
class HasilVerifikasi:
    """Hasil terstruktur dari proses verifikasi tanda tangan digital."""

    valid: bool
    status: str  # "VALID" | "TIDAK_VALID"
    alasan: str
    info: dict[str, Any] | None = None
    sha256_berkas_saat_ini: str | None = None
    fingerprint_kunci_publik: str | None = None


def buat_slug(teks: str) -> str:
    """Mengubah nama pemilik kunci menjadi nama file yang aman."""
    hasil = re.sub(r"[^a-z0-9]+", "_", teks.lower()).strip("_")
    return hasil or "kunci"


def hitung_sha256(path_berkas: str) -> str:
    """Menghitung hash SHA-256 berkas secara bertahap agar hemat memori."""
    hasher = hashlib.sha256()
    with open(path_berkas, "rb") as f:
        for blok in iter(lambda: f.read(1024 * 1024), b""):
            hasher.update(blok)
    return hasher.hexdigest()


def sidik_jari_kunci(public_key: rsa.RSAPublicKey) -> str:
    """Menghitung SHA-256 fingerprint dari kunci publik (format DER SubjectPublicKeyInfo)."""
    der_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der_bytes).hexdigest()


def _padding_pss() -> padding.PSS:
    return padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH,
    )


def _muatan_kanonik(meta: dict[str, Any]) -> bytes:
    """
    Menyusun payload kanonik (deterministik) yang akan ditandatangani.
    Hash berkas dan seluruh metadata pengesahan diikat menjadi satu kesatuan
    sehingga manipulasi berkas atau metadata akan langsung terdeteksi.
    """
    inti = {
        "versi": meta["versi"],
        "algoritma": meta["algoritma"],
        "nama_berkas": meta["nama_berkas"],
        "ukuran_berkas": meta["ukuran_berkas"],
        "sha256": meta["sha256"],
        "penandatangan": meta["penandatangan"],
        "jabatan": meta["jabatan"],
        "nama_kegiatan": meta.get("nama_kegiatan", ""),
        "organisasi": meta.get("organisasi", ""),
        "waktu": meta["waktu"],
        "fingerprint_kunci": meta["fingerprint_kunci"],
    }
    return json.dumps(
        inti,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")


def buat_pasangan_kunci(
    nama_pemilik: str,
    password: str,
    folder_output: str = FOLDER_KUNCI_DEFAULT,
    timpa: bool = True,
) -> dict[str, str]:
    """Membuat pasangan kunci RSA-3072 untuk penandatangan (Kepala Sekolah / Guru)."""
    if not nama_pemilik.strip():
        raise ValueError("Nama pemilik kunci tidak boleh kosong.")
    if len(password) < MIN_PANJANG_PASSWORD:
        raise ValueError(f"Password minimal {MIN_PANJANG_PASSWORD} karakter.")

    os.makedirs(folder_output, exist_ok=True)
    slug = buat_slug(nama_pemilik)
    path_privat = os.path.join(folder_output, f"{slug}_private.pem")
    path_publik = os.path.join(folder_output, f"{slug}_public.pem")

    if not timpa and (os.path.exists(path_privat) or os.path.exists(path_publik)):
        raise FileExistsError(
            f"File kunci untuk '{nama_pemilik}' sudah ada di folder '{folder_output}'."
        )

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=UKURAN_KUNCI_RSA,
    )
    public_key = private_key.public_key()

    enkripsi = serialization.BestAvailableEncryption(password.encode("utf-8"))
    with open(path_privat, "wb") as f:
        f.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=enkripsi,
            )
        )
    try:
        os.chmod(path_privat, 0o600)
    except OSError:
        pass

    with open(path_publik, "wb") as f:
        f.write(
            public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )

    return {
        "path_privat": path_privat,
        "path_publik": path_publik,
        "fingerprint": sidik_jari_kunci(public_key),
    }


def tandatangani_berkas(
    path_berkas: str,
    path_kunci_privat: str,
    password: str,
    penandatangan: str,
    jabatan: str,
    nama_kegiatan: str = "",
    organisasi: str = "OSIS",
    path_output: str | None = None,
) -> dict[str, Any]:
    """Menandatangani berkas secara digital dan menghasilkan sertifikat .sig.json."""
    if not os.path.isfile(path_berkas):
        raise FileNotFoundError(f"Berkas tidak ditemukan: {path_berkas}")
    if not os.path.isfile(path_kunci_privat):
        raise FileNotFoundError(f"Kunci privat tidak ditemukan: {path_kunci_privat}")
    if not penandatangan.strip() or not jabatan.strip():
        raise ValueError("Nama penandatangan dan jabatan wajib diisi.")

    with open(path_kunci_privat, "rb") as f:
        try:
            private_key = serialization.load_pem_private_key(
                f.read(),
                password=password.encode("utf-8"),
            )
        except (ValueError, TypeError) as exc:
            raise ValueError("Password salah atau file kunci privat tidak valid.") from exc

    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise ValueError("Kunci privat harus bertipe RSA.")

    meta: dict[str, Any] = {
        "versi": VERSI_FORMAT,
        "algoritma": ALGORITMA,
        "nama_berkas": os.path.basename(path_berkas),
        "ukuran_berkas": os.path.getsize(path_berkas),
        "sha256": hitung_sha256(path_berkas),
        "penandatangan": penandatangan.strip(),
        "jabatan": jabatan.strip(),
        "nama_kegiatan": nama_kegiatan.strip(),
        "organisasi": organisasi.strip(),
        "waktu": datetime.now(WIB).isoformat(timespec="seconds"),
        "fingerprint_kunci": sidik_jari_kunci(private_key.public_key()),
    }

    tanda_tangan_bytes = private_key.sign(
        _muatan_kanonik(meta),
        _padding_pss(),
        hashes.SHA256(),
    )
    meta["tanda_tangan"] = base64.b64encode(tanda_tangan_bytes).decode("ascii")

    tujuan = path_output or (path_berkas + EKSTENSI_TTD)
    with open(tujuan, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2, ensure_ascii=False)

    return {
        "path_sig": tujuan,
        "metadata": meta,
    }


def verifikasi_berkas(
    path_berkas: str,
    path_kunci_publik: str,
    path_sig: str | None = None,
) -> HasilVerifikasi:
    """Memverifikasi keaslian dan integritas berkas menggunakan kunci publik penandatangan."""
    if not os.path.isfile(path_berkas):
        return HasilVerifikasi(
            valid=False,
            status="TIDAK_VALID",
            alasan=f"Berkas target tidak ditemukan: {path_berkas}",
        )

    lokasi_sig = path_sig or (path_berkas + EKSTENSI_TTD)
    if not os.path.isfile(lokasi_sig):
        return HasilVerifikasi(
            valid=False,
            status="TIDAK_VALID",
            alasan=f"File tanda tangan tidak ditemukan: {lokasi_sig}",
        )

    if not os.path.isfile(path_kunci_publik):
        return HasilVerifikasi(
            valid=False,
            status="TIDAK_VALID",
            alasan=f"File kunci publik tidak ditemukan: {path_kunci_publik}",
        )

    try:
        with open(lokasi_sig, "r", encoding="utf-8") as f:
            meta = json.load(f)
        if not isinstance(meta, dict):
            raise ValueError("Format JSON tanda tangan bukan objek.")
        sig_bytes = base64.b64decode(meta["tanda_tangan"], validate=True)
    except Exception as exc:
        return HasilVerifikasi(
            valid=False,
            status="TIDAK_VALID",
            alasan=f"File tanda tangan rusak atau format tidak valid: {exc}",
        )

    if meta.get("algoritma") != ALGORITMA:
        return HasilVerifikasi(
            valid=False,
            status="TIDAK_VALID",
            alasan=f"Algoritma tidak didukung atau dimodifikasi: {meta.get('algoritma')}",
            info=meta,
        )

    try:
        with open(path_kunci_publik, "rb") as f:
            public_key = serialization.load_pem_public_key(f.read())
        if not isinstance(public_key, rsa.RSAPublicKey):
            raise ValueError("Kunci publik bukan kunci RSA.")
    except Exception as exc:
        return HasilVerifikasi(
            valid=False,
            status="TIDAK_VALID",
            alasan=f"File kunci publik rusak atau tidak valid: {exc}",
            info=meta,
        )

    fp_publik = sidik_jari_kunci(public_key)
    sha_saat_ini = hitung_sha256(path_berkas)

    # 1. Cocokkan sidik jari kunci publik
    if fp_publik != meta.get("fingerprint_kunci"):
        return HasilVerifikasi(
            valid=False,
            status="TIDAK_VALID",
            alasan="Kunci publik TIDAK COCOK dengan kunci yang digunakan untuk menandatangani berkas.",
            info=meta,
            sha256_berkas_saat_ini=sha_saat_ini,
            fingerprint_kunci_publik=fp_publik,
        )

    # 2. Periksa integritas berkas (SHA-256)
    if sha_saat_ini != meta.get("sha256"):
        return HasilVerifikasi(
            valid=False,
            status="TIDAK_VALID",
            alasan="Isi berkas SUDAH BERUBAH setelah ditandatangani (hash SHA-256 tidak cocok).",
            info=meta,
            sha256_berkas_saat_ini=sha_saat_ini,
            fingerprint_kunci_publik=fp_publik,
        )

    # 3. Verifikasi tanda tangan kriptografis RSA-PSS atas hash + metadata
    try:
        public_key.verify(
            sig_bytes,
            _muatan_kanonik(meta),
            _padding_pss(),
            hashes.SHA256(),
        )
    except InvalidSignature:
        return HasilVerifikasi(
            valid=False,
            status="TIDAK_VALID",
            alasan="Tanda tangan kriptografis TIDAK SAH (tanda tangan atau metadata telah dimanipulasi).",
            info=meta,
            sha256_berkas_saat_ini=sha_saat_ini,
            fingerprint_kunci_publik=fp_publik,
        )
    except KeyError as exc:
        return HasilVerifikasi(
            valid=False,
            status="TIDAK_VALID",
            alasan=f"Metadata wajib pada file tanda tangan hilang: {exc}",
            info=meta,
            sha256_berkas_saat_ini=sha_saat_ini,
            fingerprint_kunci_publik=fp_publik,
        )

    return HasilVerifikasi(
        valid=True,
        status="VALID",
        alasan="Berkas ASLI, sah ditandatangani oleh pihak berwenang, dan belum pernah diubah.",
        info=meta,
        sha256_berkas_saat_ini=sha_saat_ini,
        fingerprint_kunci_publik=fp_publik,
    )


# ==============================================================================
# BAGIAN 2: SIMULASI ALUR SEKOLAH & UJI SERANGAN
# ==============================================================================
def jalankan_simulasi() -> int:
    print("=== SIMULASI PENGESAHAN BERKAS ACARA OSIS ===\n")
    with tempfile.TemporaryDirectory() as tmp:
        folder_kunci = os.path.join(tmp, "keys")
        berkas_proposal = os.path.join(tmp, "proposal_pensi_osis.txt")

        with open(berkas_proposal, "w", encoding="utf-8") as f:
            f.write(
                "PROPOSAL KEGIATAN PENTAS SENI & BAKTI SOSIAL OSIS 2026\n"
                "Pemohon : OSIS SMA Negeri Harapan\n"
                "Anggaran: Rp 15.000.000\n"
                "Tanggal : 20 Desember 2026\n"
            )

        print("[1] Membuat kunci RSA-3072 untuk Kepala Sekolah dan Guru Lain...")
        kunci_kepsek = buat_pasangan_kunci("Kepala Sekolah", "RahasiaKepsek#2026", folder_kunci)
        kunci_guru_lain = buat_pasangan_kunci("Guru Lain", "RahasiaGuru#2026", folder_kunci)
        print(f"    Fingerprint Kepala Sekolah : {kunci_kepsek['fingerprint'][:24]}...")

        print("\n[2] Kepala Sekolah menandatangani proposal OSIS...")
        hasil_ttd = tandatangani_berkas(
            path_berkas=berkas_proposal,
            path_kunci_privat=kunci_kepsek["path_privat"],
            password="RahasiaKepsek#2026",
            penandatangan="Drs. Budi Santoso, M.Pd.",
            jabatan="Kepala Sekolah",
            nama_kegiatan="Pentas Seni & Bakti Sosial OSIS 2026",
            organisasi="OSIS SMA Negeri Harapan",
        )
        path_sig = hasil_ttd["path_sig"]
        print(f"    File tanda tangan dibuat: {os.path.basename(path_sig)}")

        print("\n[3] Verifikasi Normal (berkas asli + kunci publik Kepala Sekolah):")
        v1 = verifikasi_berkas(berkas_proposal, kunci_kepsek["path_publik"], path_sig)
        print(f"    -> Status: {v1.status} | {v1.alasan}")

        print("\n[4] Simulasi Serangan 1: Isi proposal diubah (anggaran dinaikkan)!")
        berkas_palsu = os.path.join(tmp, "proposal_pensi_osis_diubah.txt")
        with open(berkas_palsu, "w", encoding="utf-8") as f:
            f.write(
                "PROPOSAL KEGIATAN PENTAS SENI & BAKTI SOSIAL OSIS 2026\n"
                "Pemohon : OSIS SMA Negeri Harapan\n"
                "Anggaran: Rp 95.000.000\n"
                "Tanggal : 20 Desember 2026\n"
            )
        v2 = verifikasi_berkas(berkas_palsu, kunci_kepsek["path_publik"], path_sig)
        print(f"    -> Status: {v2.status} | {v2.alasan}")

        print("\n[5] Simulasi Serangan 2: Metadata .sig.json (nama penandatangan) diedit!")
        path_sig_palsu = os.path.join(tmp, "palsu.sig.json")
        with open(path_sig, "r", encoding="utf-8") as f:
            meta_palsu = json.load(f)
        meta_palsu["penandatangan"] = "Oknum Palsu"
        with open(path_sig_palsu, "w", encoding="utf-8") as f:
            json.dump(meta_palsu, f)
        v3 = verifikasi_berkas(berkas_proposal, kunci_kepsek["path_publik"], path_sig_palsu)
        print(f"    -> Status: {v3.status} | {v3.alasan}")

        print("\n[6] Simulasi Serangan 3: Diverifikasi dengan kunci publik guru lain:")
        v4 = verifikasi_berkas(berkas_proposal, kunci_guru_lain["path_publik"], path_sig)
        print(f"    -> Status: {v4.status} | {v4.alasan}")

    print("\n=== SIMULASI SELESAI ===")
    return 0


# ==============================================================================
# BAGIAN 3: ANTARMUKA CLI & MENU INTERAKTIF
# ==============================================================================
def _minta_password(konfirmasi: bool = False) -> str:
    pw = getpass.getpass("Password kunci privat: ")
    if konfirmasi:
        pw2 = getpass.getpass("Ulangi password     : ")
        if pw != pw2:
            raise ValueError("Password dan konfirmasi tidak cocok.")
        if len(pw) < MIN_PANJANG_PASSWORD:
            raise ValueError(f"Password minimal {MIN_PANJANG_PASSWORD} karakter.")
    return pw


def cetak_hasil_verifikasi(hasil: HasilVerifikasi) -> None:
    garis = "=" * 66
    print(garis)
    if hasil.valid:
        print("  [VALID] TANDA TANGAN DIGITAL SAH & BERKAS ASLI")
    else:
        print("  [TIDAK VALID] VERIFIKASI GAGAL")
    print(f"  Keterangan : {hasil.alasan}")

    info = hasil.info
    if info:
        print("-" * 66)
        print(f"  Berkas         : {info.get('nama_berkas')} ({info.get('ukuran_berkas')} byte)")
        print(f"  Kegiatan       : {info.get('nama_kegiatan') or '-'}")
        print(f"  Organisasi     : {info.get('organisasi') or '-'}")
        print(f"  Penandatangan  : {info.get('penandatangan')} ({info.get('jabatan')})")
        print(f"  Waktu Sah      : {info.get('waktu')}")
        print(f"  Algoritma      : {info.get('algoritma')}")
        print(f"  SHA-256 (TTD)  : {info.get('sha256')}")
        if hasil.sha256_berkas_saat_ini:
            print(f"  SHA-256 (File) : {hasil.sha256_berkas_saat_ini}")
        print(f"  Fingerprint Key: {info.get('fingerprint_kunci', '')[:32]}...")
    print(garis)


def cmd_genkey(args: argparse.Namespace) -> int:
    nama = args.nama or input("Nama pemilik kunci (mis. Kepala Sekolah): ").strip()
    pw = _minta_password(konfirmasi=True)
    hasil = buat_pasangan_kunci(nama, pw, folder_output=args.folder)
    print("\nPasangan kunci RSA-3072 berhasil dibuat:")
    print(f"  Kunci Privat (RAHASIA)   : {hasil['path_privat']}")
    print(f"  Kunci Publik (dibagikan) : {hasil['path_publik']}")
    print(f"  Fingerprint              : {hasil['fingerprint']}")
    return 0


def cmd_sign(args: argparse.Namespace) -> int:
    berkas = args.berkas or input("Path berkas yang akan ditandatangani: ").strip().strip('"')
    kunci = args.kunci or input("Path kunci privat (.pem)           : ").strip().strip('"')
    nama = args.nama or input("Nama penandatangan                 : ").strip()
    jabatan = args.jabatan or input("Jabatan (mis. Kepala Sekolah)      : ").strip()
    kegiatan = (
        args.kegiatan
        if args.kegiatan is not None
        else input("Nama acara/kegiatan (opsional)     : ").strip()
    )
    organisasi = (
        args.organisasi
        if args.organisasi is not None
        else (input("Organisasi pemohon [OSIS]          : ").strip() or "OSIS")
    )
    pw = _minta_password(konfirmasi=False)

    res = tandatangani_berkas(
        path_berkas=berkas,
        path_kunci_privat=kunci,
        password=pw,
        penandatangan=nama,
        jabatan=jabatan,
        nama_kegiatan=kegiatan,
        organisasi=organisasi,
        path_output=args.output,
    )
    print("\nBerkas berhasil ditandatangani:")
    print(f"  File sertifikat TTD : {res['path_sig']}")
    print(f"  SHA-256 berkas      : {res['metadata']['sha256']}")
    print(f"  Waktu pengesahan    : {res['metadata']['waktu']}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    berkas = args.berkas or input("Path berkas yang akan diverifikasi : ").strip().strip('"')
    publik = args.publik or input("Path kunci publik penandatangan    : ").strip().strip('"')
    sig = args.sig
    if sig is None and getattr(args, "cmd", None) in (None, "cli"):
        sig_in = input("Path file .sig.json [Enter=otomatis]: ").strip().strip('"')
        sig = sig_in or None

    hasil = verifikasi_berkas(berkas, publik, sig)
    cetak_hasil_verifikasi(hasil)
    return 0 if hasil.valid else 1


def menu_interaktif() -> int:
    while True:
        print("\n=== SISTEM TANDA TANGAN DIGITAL - PENGESAHAN BERKAS SEKOLAH ===")
        print("1. Buat pasangan kunci (Kepala Sekolah / Guru Penanggung Jawab)")
        print("2. Tandatangani berkas pengesahan (Aksi Penandatanganan)")
        print("3. Verifikasi keaslian berkas     (Aksi Verifikasi)")
        print("4. Jalankan simulasi demo & uji serangan")
        print("5. Buka antarmuka GUI desktop")
        print("0. Keluar")
        pilihan = input("Pilih menu [0-5]: ").strip()

        ns = argparse.Namespace(
            cmd=None,
            nama=None,
            folder=FOLDER_KUNCI_DEFAULT,
            berkas=None,
            kunci=None,
            jabatan=None,
            kegiatan=None,
            organisasi=None,
            output=None,
            publik=None,
            sig=None,
        )
        try:
            if pilihan == "1":
                cmd_genkey(ns)
            elif pilihan == "2":
                cmd_sign(ns)
            elif pilihan == "3":
                cmd_verify(ns)
            elif pilihan == "4":
                jalankan_simulasi()
            elif pilihan == "5":
                jalankan_gui()
            elif pilihan == "0":
                print("Selesai.")
                return 0
            else:
                print("Pilihan tidak valid.")
        except Exception as exc:
            print(f"\n[ERROR] {exc}")


# ==============================================================================
# BAGIAN 4: ANTARMUKA GUI DESKTOP (TKINTER)
# ==============================================================================
def jalankan_gui() -> None:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    class AplikasiTandaTanganDigital(tk.Tk):
        def __init__(self) -> None:
            super().__init__()
            self.title("Sistem Tanda Tangan Digital - Pengesahan Berkas Sekolah")
            self.geometry("760x600")
            self.minsize(700, 560)

            style = ttk.Style(self)
            if "vista" in style.theme_names():
                style.theme_use("vista")
            elif "clam" in style.theme_names():
                style.theme_use("clam")

            self._bangun_header()
            self._bangun_tabs()

        def _bangun_header(self) -> None:
            header = tk.Frame(self, bg="#1e3a5f", padx=16, pady=12)
            header.pack(fill="x")

            tk.Label(
                header,
                text="Sistem Tanda Tangan Digital Pengesahan Berkas Sekolah",
                font=("Segoe UI", 14, "bold"),
                fg="white",
                bg="#1e3a5f",
            ).pack(anchor="w")
            tk.Label(
                header,
                text="RSA-3072 + RSA-PSS + SHA-256  |  Pengesahan Proposal & Surat Acara OSIS oleh Kepala Sekolah / Guru",
                font=("Segoe UI", 9),
                fg="#dbeafe",
                bg="#1e3a5f",
            ).pack(anchor="w", pady=(2, 0))

        def _bangun_tabs(self) -> None:
            notebook = ttk.Notebook(self)
            notebook.pack(fill="both", expand=True, padx=12, pady=12)

            tab_sign = ttk.Frame(notebook, padding=14)
            tab_verify = ttk.Frame(notebook, padding=14)
            tab_key = ttk.Frame(notebook, padding=14)

            notebook.add(tab_sign, text=" 1. Tandatangani Berkas ")
            notebook.add(tab_verify, text=" 2. Verifikasi Berkas ")
            notebook.add(tab_key, text=" 3. Buat Pasangan Kunci ")

            self._bangun_tab_sign(tab_sign)
            self._bangun_tab_verify(tab_verify)
            self._bangun_tab_key(tab_key)

        def _baris_file(
            self,
            parent: tk.Widget,
            row: int,
            label: str,
            var: tk.StringVar,
            filetypes: list[tuple[str, str]],
            folder_mode: bool = False,
            on_pick=None,
        ) -> None:
            ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", pady=5)
            entry = ttk.Entry(parent, textvariable=var, width=52)
            entry.grid(row=row, column=1, sticky="ew", padx=(8, 6), pady=5)

            def pilih() -> None:
                if folder_mode:
                    path = filedialog.askdirectory(title=label)
                else:
                    path = filedialog.askopenfilename(title=label, filetypes=filetypes)
                if path:
                    var.set(path)
                    if on_pick:
                        on_pick(path)

            ttk.Button(parent, text="Pilih...", command=pilih, width=10).grid(
                row=row, column=2, pady=5
            )

        @staticmethod
        def _tulis_log(widget: tk.Text, teks: str) -> None:
            widget.configure(state="normal")
            widget.delete("1.0", "end")
            widget.insert("1.0", teks)
            widget.configure(state="disabled")

        def _bangun_tab_sign(self, parent: ttk.Frame) -> None:
            parent.columnconfigure(1, weight=1)
            ttk.Label(
                parent,
                text="Digunakan oleh Kepala Sekolah / Guru Penanggung Jawab untuk mengesahkan berkas menggunakan Kunci Privat.",
                foreground="#334155",
                wraplength=680,
            ).grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 10))

            self.sign_berkas = tk.StringVar()
            self.sign_kunci = tk.StringVar()
            self.sign_password = tk.StringVar()
            self.sign_nama = tk.StringVar()
            self.sign_jabatan = tk.StringVar(value="Kepala Sekolah")
            self.sign_kegiatan = tk.StringVar()
            self.sign_org = tk.StringVar(value="OSIS")

            self._baris_file(
                parent,
                1,
                "Berkas Pengesahan",
                self.sign_berkas,
                [("Semua Berkas", "*.*"), ("PDF", "*.pdf"), ("Dokumen Word", "*.docx")],
            )
            self._baris_file(
                parent,
                2,
                "Kunci Privat (.pem)",
                self.sign_kunci,
                [("PEM Key", "*.pem"), ("Semua Berkas", "*.*")],
            )

            ttk.Label(parent, text="Password Kunci Privat").grid(row=3, column=0, sticky="w", pady=5)
            ttk.Entry(parent, textvariable=self.sign_password, show="*").grid(
                row=3, column=1, columnspan=2, sticky="ew", padx=(8, 0), pady=5
            )

            ttk.Label(parent, text="Nama Penandatangan").grid(row=4, column=0, sticky="w", pady=5)
            ttk.Entry(parent, textvariable=self.sign_nama).grid(
                row=4, column=1, columnspan=2, sticky="ew", padx=(8, 0), pady=5
            )

            ttk.Label(parent, text="Jabatan").grid(row=5, column=0, sticky="w", pady=5)
            ttk.Combobox(
                parent,
                textvariable=self.sign_jabatan,
                values=["Kepala Sekolah", "Wakil Kepala Sekolah", "Pembina OSIS", "Guru Penanggung Jawab"],
            ).grid(row=5, column=1, columnspan=2, sticky="ew", padx=(8, 0), pady=5)

            ttk.Label(parent, text="Nama Kegiatan / Acara").grid(row=6, column=0, sticky="w", pady=5)
            ttk.Entry(parent, textvariable=self.sign_kegiatan).grid(
                row=6, column=1, columnspan=2, sticky="ew", padx=(8, 0), pady=5
            )

            ttk.Label(parent, text="Organisasi Pemohon").grid(row=7, column=0, sticky="w", pady=5)
            ttk.Entry(parent, textvariable=self.sign_org).grid(
                row=7, column=1, columnspan=2, sticky="ew", padx=(8, 0), pady=5
            )

            ttk.Button(
                parent,
                text="Tandatangani Berkas Sekarang",
                command=self._aksi_tandatangani,
            ).grid(row=8, column=0, columnspan=3, sticky="ew", pady=(12, 10))

            self.sign_log = tk.Text(parent, height=8, state="disabled", bg="#f8fafc", relief="solid", bd=1)
            self.sign_log.grid(row=9, column=0, columnspan=3, sticky="nsew")
            parent.rowconfigure(9, weight=1)

        def _aksi_tandatangani(self) -> None:
            try:
                res = tandatangani_berkas(
                    path_berkas=self.sign_berkas.get().strip(),
                    path_kunci_privat=self.sign_kunci.get().strip(),
                    password=self.sign_password.get(),
                    penandatangan=self.sign_nama.get().strip(),
                    jabatan=self.sign_jabatan.get().strip(),
                    nama_kegiatan=self.sign_kegiatan.get().strip(),
                    organisasi=self.sign_org.get().strip(),
                )
                meta = res["metadata"]
                ringkasan = (
                    "BERKAS BERHASIL DITANDATANGANI\n"
                    f"File Sertifikat TTD : {res['path_sig']}\n"
                    f"Nama Berkas         : {meta['nama_berkas']} ({meta['ukuran_berkas']} byte)\n"
                    f"Penandatangan       : {meta['penandatangan']} ({meta['jabatan']})\n"
                    f"Kegiatan / Org      : {meta['nama_kegiatan'] or '-'} / {meta['organisasi'] or '-'}\n"
                    f"Waktu Pengesahan    : {meta['waktu']}\n"
                    f"SHA-256 Berkas      : {meta['sha256']}\n"
                    f"Fingerprint Kunci   : {meta['fingerprint_kunci']}\n\n"
                    "Serahkan berkas asli beserta file .sig.json kepada pemohon (OSIS)."
                )
                self._tulis_log(self.sign_log, ringkasan)
                self.sign_password.set("")
                messagebox.showinfo("Berhasil", f"Berkas berhasil ditandatangani!\nOutput: {res['path_sig']}")
            except Exception as exc:
                messagebox.showerror("Gagal Menandatangani", str(exc))

        def _bangun_tab_verify(self, parent: ttk.Frame) -> None:
            parent.columnconfigure(1, weight=1)
            ttk.Label(
                parent,
                text="Digunakan oleh OSIS, panitia, atau pemeriksa untuk memastikan berkas asli dan sah ditandatangani menggunakan Kunci Publik.",
                foreground="#334155",
                wraplength=680,
            ).grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 10))

            self.ver_berkas = tk.StringVar()
            self.ver_sig = tk.StringVar()
            self.ver_publik = tk.StringVar()

            def auto_isi_sig(path_berkas: str) -> None:
                kandidat = path_berkas + EKSTENSI_TTD
                if os.path.isfile(kandidat):
                    self.ver_sig.set(kandidat)

            self._baris_file(
                parent,
                1,
                "Berkas yang Diperiksa",
                self.ver_berkas,
                [("Semua Berkas", "*.*"), ("PDF", "*.pdf"), ("Dokumen Word", "*.docx")],
                on_pick=auto_isi_sig,
            )
            self._baris_file(
                parent,
                2,
                "File Tanda Tangan (.sig.json)",
                self.ver_sig,
                [("Signature JSON", "*.sig.json"), ("JSON", "*.json"), ("Semua Berkas", "*.*")],
            )
            self._baris_file(
                parent,
                3,
                "Kunci Publik Penandatangan",
                self.ver_publik,
                [("PEM Public Key", "*.pem"), ("Semua Berkas", "*.*")],
            )

            ttk.Button(
                parent,
                text="Verifikasi Keaslian Berkas",
                command=self._aksi_verifikasi,
            ).grid(row=4, column=0, columnspan=3, sticky="ew", pady=(12, 10))

            self.ver_banner = tk.Label(
                parent,
                text="Belum ada berkas yang diverifikasi",
                font=("Segoe UI", 11, "bold"),
                bg="#e2e8f0",
                fg="#334155",
                pady=10,
            )
            self.ver_banner.grid(row=5, column=0, columnspan=3, sticky="ew", pady=(0, 8))

            self.ver_log = tk.Text(parent, height=11, state="disabled", bg="#f8fafc", relief="solid", bd=1)
            self.ver_log.grid(row=6, column=0, columnspan=3, sticky="nsew")
            parent.rowconfigure(6, weight=1)

        def _aksi_verifikasi(self) -> None:
            sig_path = self.ver_sig.get().strip() or None
            hasil = verifikasi_berkas(
                path_berkas=self.ver_berkas.get().strip(),
                path_kunci_publik=self.ver_publik.get().strip(),
                path_sig=sig_path,
            )

            if hasil.valid:
                self.ver_banner.configure(
                    text="VALID — Berkas ASLI dan SAH Ditandatangani",
                    bg="#dcfce7",
                    fg="#166534",
                )
            else:
                self.ver_banner.configure(
                    text="TIDAK VALID — Verifikasi Gagal / Berkas Terindikasi Dimanipulasi",
                    bg="#fee2e2",
                    fg="#991b1b",
                )

            baris = [f"Status     : {hasil.status}", f"Keterangan : {hasil.alasan}"]
            if hasil.info:
                info = hasil.info
                baris.extend(
                    [
                        "-" * 60,
                        f"Nama Berkas       : {info.get('nama_berkas')} ({info.get('ukuran_berkas')} byte)",
                        f"Kegiatan / Acara  : {info.get('nama_kegiatan') or '-'}",
                        f"Organisasi        : {info.get('organisasi') or '-'}",
                        f"Penandatangan     : {info.get('penandatangan')} ({info.get('jabatan')})",
                        f"Waktu Pengesahan  : {info.get('waktu')}",
                        f"Algoritma         : {info.get('algoritma')}",
                        f"SHA-256 (di TTD)  : {info.get('sha256')}",
                        f"SHA-256 (Berkas)  : {hasil.sha256_berkas_saat_ini or '-'}",
                        f"Fingerprint TTD   : {info.get('fingerprint_kunci')}",
                        f"Fingerprint Publik: {hasil.fingerprint_kunci_publik or '-'}",
                    ]
                )
            self._tulis_log(self.ver_log, "\n".join(baris))

        def _bangun_tab_key(self, parent: ttk.Frame) -> None:
            parent.columnconfigure(1, weight=1)
            ttk.Label(
                parent,
                text="Membuat pasangan kunci RSA-3072 baru untuk pejabat sekolah (Kepala Sekolah / Guru Pembina).",
                foreground="#334155",
                wraplength=680,
            ).grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 10))

            self.key_nama = tk.StringVar(value="Kepala Sekolah")
            self.key_folder = tk.StringVar(value=os.path.abspath(FOLDER_KUNCI_DEFAULT))
            self.key_pw1 = tk.StringVar()
            self.key_pw2 = tk.StringVar()

            ttk.Label(parent, text="Nama Pemilik Kunci").grid(row=1, column=0, sticky="w", pady=5)
            ttk.Entry(parent, textvariable=self.key_nama).grid(
                row=1, column=1, columnspan=2, sticky="ew", padx=(8, 0), pady=5
            )

            self._baris_file(parent, 2, "Folder Penyimpanan", self.key_folder, [], folder_mode=True)

            ttk.Label(parent, text="Password Kunci Privat (min. 8)").grid(row=3, column=0, sticky="w", pady=5)
            ttk.Entry(parent, textvariable=self.key_pw1, show="*").grid(
                row=3, column=1, columnspan=2, sticky="ew", padx=(8, 0), pady=5
            )

            ttk.Label(parent, text="Ulangi Password").grid(row=4, column=0, sticky="w", pady=5)
            ttk.Entry(parent, textvariable=self.key_pw2, show="*").grid(
                row=4, column=1, columnspan=2, sticky="ew", padx=(8, 0), pady=5
            )

            ttk.Button(
                parent,
                text="Generate Pasangan Kunci RSA-3072",
                command=self._aksi_buat_kunci,
            ).grid(row=5, column=0, columnspan=3, sticky="ew", pady=(12, 10))

            self.key_log = tk.Text(parent, height=9, state="disabled", bg="#f8fafc", relief="solid", bd=1)
            self.key_log.grid(row=6, column=0, columnspan=3, sticky="nsew")
            parent.rowconfigure(6, weight=1)

        def _aksi_buat_kunci(self) -> None:
            pw1 = self.key_pw1.get()
            pw2 = self.key_pw2.get()
            if pw1 != pw2:
                messagebox.showerror("Error", "Password dan ulangi password tidak sama.")
                return
            try:
                res = buat_pasangan_kunci(
                    nama_pemilik=self.key_nama.get().strip(),
                    password=pw1,
                    folder_output=self.key_folder.get().strip() or FOLDER_KUNCI_DEFAULT,
                )
                teks = (
                    "PASANGAN KUNCI RSA-3072 BERHASIL DIBUAT\n"
                    f"Kunci Privat (RAHASIA)   : {res['path_privat']}\n"
                    f"Kunci Publik (Dibagikan) : {res['path_publik']}\n"
                    f"Fingerprint Kunci        : {res['fingerprint']}\n\n"
                    "Catatan Keamanan:\n"
                    "- Simpan kunci privat secara rahasia (hanya dipegang penandatangan).\n"
                    "- Bagikan kunci publik kepada OSIS/panitia untuk verifikasi berkas."
                )
                self._tulis_log(self.key_log, teks)
                self.key_pw1.set("")
                self.key_pw2.set("")
                messagebox.showinfo("Berhasil", "Pasangan kunci berhasil dibuat!")
            except Exception as exc:
                messagebox.showerror("Gagal Membuat Kunci", str(exc))

    app = AplikasiTandaTanganDigital()
    app.mainloop()


# ==============================================================================
# BAGIAN 5: ENTRY POINT UTAMA
# ==============================================================================
def buat_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Sistem Tanda Tangan Digital (RSA-3072/PSS/SHA-256) - Pengesahan Berkas Sekolah (Single-File)"
    )
    sub = parser.add_subparsers(dest="cmd")

    sub.add_parser("gui", help="Buka antarmuka GUI desktop (default jika tanpa argumen)")
    sub.add_parser("cli", help="Buka menu interaktif di terminal")
    sub.add_parser("demo", help="Jalankan simulasi skenario OSIS + 3 uji serangan")

    p_gen = sub.add_parser("genkey", help="Buat pasangan kunci RSA-3072")
    p_gen.add_argument("--nama", help="Nama pemilik kunci (mis. Kepala Sekolah)")
    p_gen.add_argument("--folder", default=FOLDER_KUNCI_DEFAULT, help="Folder penyimpanan kunci")

    p_sign = sub.add_parser("sign", help="Tandatangani berkas")
    p_sign.add_argument("berkas", nargs="?", help="Path berkas yang akan disahkan")
    p_sign.add_argument("--kunci", help="Path kunci privat (.pem)")
    p_sign.add_argument("--nama", help="Nama penandatangan")
    p_sign.add_argument("--jabatan", help="Jabatan penandatangan")
    p_sign.add_argument("--kegiatan", default=None, help="Nama acara/kegiatan")
    p_sign.add_argument("--organisasi", default=None, help="Organisasi pemohon (mis. OSIS)")
    p_sign.add_argument("--output", help="Path file output .sig.json")

    p_ver = sub.add_parser("verify", help="Verifikasi berkas")
    p_ver.add_argument("berkas", nargs="?", help="Path berkas yang diperiksa")
    p_ver.add_argument("--publik", help="Path kunci publik penandatangan (.pem)")
    p_ver.add_argument("--sig", help="Path file .sig.json (default: <berkas>.sig.json)")

    return parser


def main() -> int:
    parser = buat_parser()
    args = parser.parse_args()

    if args.cmd in (None, "gui"):
        try:
            jalankan_gui()
            return 0
        except Exception as exc:
            if args.cmd == "gui":
                print(f"[ERROR] Gagal membuka GUI: {exc}", file=sys.stderr)
                return 1
            return menu_interaktif()

    try:
        if args.cmd == "cli":
            return menu_interaktif()
        if args.cmd == "demo":
            return jalankan_simulasi()
        if args.cmd == "genkey":
            return cmd_genkey(args)
        if args.cmd == "sign":
            return cmd_sign(args)
        if args.cmd == "verify":
            return cmd_verify(args)
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
