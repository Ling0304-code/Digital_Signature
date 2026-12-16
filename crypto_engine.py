"""
Modul Inti Kriptografi - Sistem Tanda Tangan Digital Pengesahan Berkas Sekolah
=============================================================================
Menggunakan:
- RSA-3072 (kriptografi asimetris)
- RSA-PSS dengan MGF1(SHA-256) & salt maksimal (padding probabilistik aman)
- SHA-256 (fungsi hash kriptografis untuk integritas berkas & sidik jari kunci)
- PKCS#8 + BestAvailableEncryption (enkripsi kunci privat dengan password)
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

WIB = timezone(timedelta(hours=7))
VERSI_FORMAT = "1.0"
ALGORITMA = "RSA-3072/PSS/SHA-256"
UKURAN_KUNCI_RSA = 3072
EKSTENSI_TTD = ".sig.json"
MIN_PANJANG_PASSWORD = 8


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
    """Menghitung hash SHA-256 berkas secara bertahap (hemat memori)."""
    hasher = hashlib.sha256()
    with open(path_berkas, "rb") as f:
        for blok in iter(lambda: f.read(1024 * 1024), b""):
            hasher.update(blok)
    return hasher.hexdigest()


def sidik_jari_kunci(public_key: rsa.RSAPublicKey) -> str:
    """Menghitung SHA-256 fingerprint dari kunci publik (format DER SPKI)."""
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
    sehingga perubahan sekecil apa pun pada berkas atau metadata akan terdeteksi.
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
    folder_output: str = "keys",
    timpa: bool = True,
) -> dict[str, str]:
    """
    Membuat pasangan kunci RSA-3072 untuk penandatangan (Kepala Sekolah / Guru).
    Kunci privat dienkripsi dengan password; kunci publik dibagikan ke pemohon/OSIS.
    """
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
    """
    Menandatangani berkas secara digital oleh pihak berwenang (Kepala Sekolah / Guru).
    Menghasilkan file sertifikat tanda tangan (.sig.json) berisi metadata + signature Base64.
    """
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
    """
    Memverifikasi apakah berkas benar-benar ditandatangani oleh pemilik kunci publik
    dan belum mengalami perubahan sejak ditandatangani.
    """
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

    # Pemeriksaan 1: kecocokan sidik jari kunci publik penandatangan
    if fp_publik != meta.get("fingerprint_kunci"):
        return HasilVerifikasi(
            valid=False,
            status="TIDAK_VALID",
            alasan="Kunci publik TIDAK COCOK dengan kunci yang digunakan untuk menandatangani berkas.",
            info=meta,
            sha256_berkas_saat_ini=sha_saat_ini,
            fingerprint_kunci_publik=fp_publik,
        )

    # Pemeriksaan 2: integritas isi berkas (apakah berkas berubah setelah disahkan)
    if sha_saat_ini != meta.get("sha256"):
        return HasilVerifikasi(
            valid=False,
            status="TIDAK_VALID",
            alasan="Isi berkas SUDAH BERUBAH setelah ditandatangani (hash SHA-256 tidak cocok).",
            info=meta,
            sha256_berkas_saat_ini=sha_saat_ini,
            fingerprint_kunci_publik=fp_publik,
        )

    # Pemeriksaan 3: keabsahan kriptografis tanda tangan RSA-PSS atas hash + metadata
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
