#!/usr/bin/env python3
"""
Simulasi Alur Lengkap Pengesahan Berkas OSIS Sekolah
Mendemonstrasikan:
1. Pembuatan kunci Kepala Sekolah & Guru lain (untuk uji pemalsuan kunci)
2. Pengesahan proposal kegiatan OSIS oleh Kepala Sekolah
3. Verifikasi sukses oleh panitia OSIS
4. Uji serangan 1: Isi proposal diubah 1 karakter setelah ditandatangani -> DITOLAK
5. Uji serangan 2: Metadata (nama penandatangan/kegiatan) di .sig.json diubah -> DITOLAK
6. Uji serangan 3: Verifikasi menggunakan kunci publik pihak lain -> DITOLAK
"""

from __future__ import annotations

import json
import os
import tempfile

from crypto_engine import (
    buat_pasangan_kunci,
    tandatangani_berkas,
    verifikasi_berkas,
)


def jalankan_simulasi() -> None:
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

        print("\n[4] Simulasi Serangan 1: Pihak tidak bertanggung jawab mengubah anggaran proposal!")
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

        print("\n[5] Simulasi Serangan 2: Isi .sig.json (nama penandatangan) diedit manual!")
        path_sig_palsu = os.path.join(tmp, "palsu.sig.json")
        with open(path_sig, "r", encoding="utf-8") as f:
            meta_palsu = json.load(f)
        meta_palsu["penandatangan"] = "Oknum Palsu"
        with open(path_sig_palsu, "w", encoding="utf-8") as f:
            json.dump(meta_palsu, f)
        v3 = verifikasi_berkas(berkas_proposal, kunci_kepsek["path_publik"], path_sig_palsu)
        print(f"    -> Status: {v3.status} | {v3.alasan}")

        print("\n[6] Simulasi Serangan 3: Diverifikasi dengan kunci publik guru lain (bukan Kepala Sekolah):")
        v4 = verifikasi_berkas(berkas_proposal, kunci_guru_lain["path_publik"], path_sig)
        print(f"    -> Status: {v4.status} | {v4.alasan}")

    print("\n=== SIMULASI SELESAI ===")


if __name__ == "__main__":
    jalankan_simulasi()
