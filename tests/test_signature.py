"""Unit tests untuk modul kriptografi tanda tangan digital."""

from __future__ import annotations

import json
import os
import tempfile
import unittest

from crypto_engine import (
    buat_pasangan_kunci,
    tandatangani_berkas,
    verifikasi_berkas,
)


class TestDigitalSignature(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = self.tmpdir.name
        self.key_dir = os.path.join(self.root, "keys")

        self.kunci_kepsek = buat_pasangan_kunci(
            "Kepala Sekolah",
            "PasswordKuat123!",
            folder_output=self.key_dir,
        )
        self.kunci_guru = buat_pasangan_kunci(
            "Guru Pembina",
            "PasswordGuru123!",
            folder_output=self.key_dir,
        )

        self.berkas = os.path.join(self.root, "proposal_osis.pdf")
        with open(self.berkas, "wb") as f:
            f.write(b"%PDF-1.4\nIsi proposal kegiatan OSIS sekolah.\n")

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_tandatangani_dan_verifikasi_berhasil(self) -> None:
        res = tandatangani_berkas(
            path_berkas=self.berkas,
            path_kunci_privat=self.kunci_kepsek["path_privat"],
            password="PasswordKuat123!",
            penandatangan="Drs. Budi",
            jabatan="Kepala Sekolah",
            nama_kegiatan="Class Meeting 2026",
            organisasi="OSIS",
        )
        hasil = verifikasi_berkas(
            self.berkas,
            self.kunci_kepsek["path_publik"],
            res["path_sig"],
        )
        self.assertTrue(hasil.valid)
        self.assertEqual(hasil.status, "VALID")
        self.assertEqual(hasil.info["penandatangan"], "Drs. Budi")

    def test_deteksi_perubahan_isi_berkas(self) -> None:
        res = tandatangani_berkas(
            path_berkas=self.berkas,
            path_kunci_privat=self.kunci_kepsek["path_privat"],
            password="PasswordKuat123!",
            penandatangan="Drs. Budi",
            jabatan="Kepala Sekolah",
        )
        # Ubah 1 byte pada berkas setelah ditandatangani
        with open(self.berkas, "ab") as f:
            f.write(b" ")

        hasil = verifikasi_berkas(
            self.berkas,
            self.kunci_kepsek["path_publik"],
            res["path_sig"],
        )
        self.assertFalse(hasil.valid)
        self.assertIn("SUDAH BERUBAH", hasil.alasan)

    def test_deteksi_perubahan_metadata_tanda_tangan(self) -> None:
        res = tandatangani_berkas(
            path_berkas=self.berkas,
            path_kunci_privat=self.kunci_kepsek["path_privat"],
            password="PasswordKuat123!",
            penandatangan="Drs. Budi",
            jabatan="Kepala Sekolah",
        )
        with open(res["path_sig"], "r", encoding="utf-8") as f:
            meta = json.load(f)
        meta["jabatan"] = "Kepala Dinas"
        with open(res["path_sig"], "w", encoding="utf-8") as f:
            json.dump(meta, f)

        hasil = verifikasi_berkas(
            self.berkas,
            self.kunci_kepsek["path_publik"],
            res["path_sig"],
        )
        self.assertFalse(hasil.valid)
        self.assertIn("TIDAK SAH", hasil.alasan)

    def test_tolak_kunci_publik_salah(self) -> None:
        res = tandatangani_berkas(
            path_berkas=self.berkas,
            path_kunci_privat=self.kunci_kepsek["path_privat"],
            password="PasswordKuat123!",
            penandatangan="Drs. Budi",
            jabatan="Kepala Sekolah",
        )
        hasil = verifikasi_berkas(
            self.berkas,
            self.kunci_guru["path_publik"],
            res["path_sig"],
        )
        self.assertFalse(hasil.valid)
        self.assertIn("TIDAK COCOK", hasil.alasan)

    def test_tolak_password_kunci_privat_salah(self) -> None:
        with self.assertRaises(ValueError):
            tandatangani_berkas(
                path_berkas=self.berkas,
                path_kunci_privat=self.kunci_kepsek["path_privat"],
                password="PasswordSalah",
                penandatangan="Drs. Budi",
                jabatan="Kepala Sekolah",
            )

    def test_tolak_file_ttd_hilang(self) -> None:
        hasil = verifikasi_berkas(
            self.berkas,
            self.kunci_kepsek["path_publik"],
            os.path.join(self.root, "tidak_ada.sig.json"),
        )
        self.assertFalse(hasil.valid)
        self.assertIn("tidak ditemukan", hasil.alasan)


if __name__ == "__main__":
    unittest.main()
