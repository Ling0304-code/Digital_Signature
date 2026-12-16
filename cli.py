#!/usr/bin/env python3
"""
Antarmuka CLI & Menu Interaktif
Sistem Tanda Tangan Digital - Pengesahan Berkas Kegiatan Sekolah
"""

from __future__ import annotations

import argparse
import getpass
import sys

from crypto_engine import (
    MIN_PANJANG_PASSWORD,
    HasilVerifikasi,
    buat_pasangan_kunci,
    tandatangani_berkas,
    verifikasi_berkas,
)

FOLDER_KUNCI_DEFAULT = "keys"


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
    kegiatan = args.kegiatan if args.kegiatan is not None else input("Nama acara/kegiatan (opsional)     : ").strip()
    organisasi = args.organisasi if args.organisasi is not None else (
        input("Organisasi pemohon [OSIS]          : ").strip() or "OSIS"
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
    if sig is None and args.cmd is None:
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
        print("0. Keluar")
        pilihan = input("Pilih menu [0-3]: ").strip()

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
            elif pilihan == "0":
                print("Selesai.")
                return 0
            else:
                print("Pilihan tidak valid.")
        except Exception as exc:
            print(f"\n[ERROR] {exc}")


def buat_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Sistem Tanda Tangan Digital (RSA-3072/PSS/SHA-256) untuk Pengesahan Berkas Sekolah"
    )
    sub = parser.add_subparsers(dest="cmd")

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
    if args.cmd is None:
        return menu_interaktif()

    try:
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
