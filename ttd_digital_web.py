#!/usr/bin/env python3
"""
Portal Tanda Tangan Digital Sekolah (Single-File Flask)
Alur Lengkap: Pengajuan Siswa/OSIS -> Pengesahan Kepsek/Guru (Tempel QR) -> Verifikasi
========================================================================================
Skema Kriptografi:
- RSA-3072 (Kunci Privat untuk Kepsek/Guru, Kunci Publik untuk verifikator)
- RSA-PSS + MGF1(SHA-256) dengan salt maksimal
- SHA-256 untuk integritas seluruh isi berkas (termasuk halaman ber-QR) & ID Kunci
- PKCS#8 terenkripsi password untuk kunci privat

Jalankan:
    python ttd_digital_web.py
Lalu buka browser ke:
    http://127.0.0.1:5000
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import threading
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import qrcode
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from flask import Flask, Response, jsonify, render_template_string, request, send_file
from PIL import Image, ImageDraw, ImageFont
from pypdf import PdfReader, PdfWriter
from reportlab.lib.pagesizes import A4
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas

# ==============================================================================
# KONFIGURASI & PENYIMPANAN PORTAL
# ==============================================================================
WIB = timezone(timedelta(hours=7))
VERSI_FORMAT = "2.0"
ALGORITMA = "RSA-3072/PSS/SHA-256"
UKURAN_KUNCI_RSA = 3072
MIN_PANJANG_PASSWORD = 8
MAX_UPLOAD_MB = 25

MARKER_BEGIN = b"\n%--TTD-DIGITAL-BEGIN--\n"
MARKER_END = b"\n%--TTD-DIGITAL-END--\n"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data_portal")
DIR_AJUAN = os.path.join(DATA_DIR, "ajuan")
DIR_DISAHKAN = os.path.join(DATA_DIR, "disahkan")
DIR_KEYS = os.path.join(DATA_DIR, "keys")
FILE_DB = os.path.join(DATA_DIR, "pengajuan.json")

DB_LOCK = threading.Lock()

PEJABAT_DEFAULT = [
    {
        "id": "kepala_sekolah",
        "nama": "Drs. Budi Santoso, M.Pd.",
        "jabatan": "Kepala Sekolah",
        "password_demo": "Kepsek#2026",
    },
    {
        "id": "guru_pembina",
        "nama": "Siti Aminah, S.Pd.",
        "jabatan": "Guru Penanggung Jawab",
        "password_demo": "Guru#2026",
    },
]

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_MB * 1024 * 1024


# ==============================================================================
# MODUL KRIPTOGRAFI & STEMPEL QR LANGSUNG KE DOKUMEN
# ==============================================================================
@dataclass
class HasilVerifikasi:
    valid: bool
    status: str  # "VALID" | "TIDAK_VALID"
    alasan: str
    info: dict[str, Any] | None = None
    sha256_berkas_saat_ini: str | None = None
    id_kunci_publik: str | None = None


def buat_slug(teks: str) -> str:
    hasil = re.sub(r"[^a-z0-9]+", "_", teks.lower()).strip("_")
    return hasil or "kunci"


def hitung_sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def id_kunci_publik(public_key: rsa.RSAPublicKey) -> str:
    """Menghitung hash SHA-256 dari kunci publik (SubjectPublicKeyInfo DER)."""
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
    """Payload deterministik yang ditandatangani RSA-PSS."""
    inti = {
        "versi": meta["versi"],
        "algoritma": meta["algoritma"],
        "nama_berkas": meta["nama_berkas"],
        "ukuran_berkas": meta["ukuran_berkas"],
        "sha256": meta["sha256"],
        "sha256_dokumen_awal": meta["sha256_dokumen_awal"],
        "penandatangan": meta["penandatangan"],
        "jabatan": meta["jabatan"],
        "nama_kegiatan": meta.get("nama_kegiatan", ""),
        "organisasi": meta.get("organisasi", ""),
        "waktu": meta["waktu"],
        "id_kunci_publik": meta["id_kunci_publik"],
    }
    return json.dumps(
        inti,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")


def _potong(teks: str, maks: int) -> str:
    teks = (teks or "-").strip() or "-"
    return teks if len(teks) <= maks else teks[: maks - 3] + "..."


def _buat_qr_pil(isi_qr: str) -> Image.Image:
    qr = qrcode.QRCode(
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=6,
        border=1,
    )
    qr.add_data(isi_qr)
    qr.make(fit=True)
    return qr.make_image(fill_color="#0f2942", back_color="white").convert("RGB")


def _teks_untuk_qr(
    penandatangan: str,
    jabatan: str,
    nama_kegiatan: str,
    organisasi: str,
    waktu: str,
    sha256_awal: str,
    id_pub: str,
) -> str:
    return (
        "PENGESAHAN BERKAS DIGITAL\n"
        f"Penandatangan: {penandatangan}\n"
        f"Jabatan: {jabatan}\n"
        f"Kegiatan: {nama_kegiatan or '-'} ({organisasi or '-'})\n"
        f"Waktu: {waktu}\n"
        f"SHA256 Awal: {sha256_awal[:24]}...\n"
        f"ID Kunci: {id_pub[:24]}..."
    )


def _konversi_txt_ke_pdf(data_txt: bytes) -> bytes:
    teks = data_txt.decode("utf-8", errors="replace")
    buf = io.BytesIO()
    pw, ph = A4
    c = canvas.Canvas(buf, pagesize=A4)
    c.setFont("Helvetica", 10)
    y = ph - 50
    for baris_asli in teks.splitlines():
        potongan = [baris_asli[i : i + 90] for i in range(0, max(len(baris_asli), 1), 90)]
        for baris in potongan:
            if y < 120:
                c.showPage()
                c.setFont("Helvetica", 10)
                y = ph - 50
            c.drawString(50, y, baris)
            y -= 15
    c.save()
    return buf.getvalue()


def _tempel_qr_ke_pdf(
    pdf_bytes: bytes,
    qr_pil: Image.Image,
    penandatangan: str,
    jabatan: str,
    nama_kegiatan: str,
    waktu: str,
    id_pub: str,
    posisi: str = "kanan_bawah",
) -> bytes:
    qr_buf = io.BytesIO()
    qr_pil.save(qr_buf, format="PNG")
    qr_buf.seek(0)

    writer = PdfWriter(clone_from=io.BytesIO(pdf_bytes))
    if len(writer.pages) == 0:
        raise ValueError("File PDF tidak memiliki halaman.")

    halaman_akhir = writer.pages[-1]
    left = float(halaman_akhir.mediabox.left)
    bottom = float(halaman_akhir.mediabox.bottom)
    pw = float(halaman_akhir.mediabox.width)
    ph = float(halaman_akhir.mediabox.height)

    stamp_w = min(228.0, max(pw - 36.0, 160.0))
    stamp_h = 74.0
    margin = 20.0

    if posisi == "kiri_bawah":
        x, y = left + margin, bottom + margin
    elif posisi == "kanan_atas":
        x, y = left + pw - stamp_w - margin, bottom + ph - stamp_h - margin
    else:
        x, y = left + pw - stamp_w - margin, bottom + margin

    ov_buf = io.BytesIO()
    oc = canvas.Canvas(ov_buf, pagesize=(left + pw, bottom + ph))
    oc.setFillColorRGB(1, 1, 1)
    oc.setStrokeColorRGB(0.12, 0.23, 0.37)
    oc.setLineWidth(1.2)
    oc.roundRect(x, y, stamp_w, stamp_h, 6, stroke=1, fill=1)

    qr_dim = stamp_h - 12.0
    oc.drawImage(ImageReader(qr_buf), x + 6, y + 6, width=qr_dim, height=qr_dim)

    tx = x + qr_dim + 12
    oc.setFillColorRGB(0.06, 0.16, 0.26)
    oc.roundRect(tx, y + stamp_h - 18, stamp_w - qr_dim - 18, 12, 3, stroke=0, fill=1)
    oc.setFillColorRGB(1, 1, 1)
    oc.setFont("Helvetica-Bold", 6.2)
    oc.drawString(tx + 4, y + stamp_h - 14.2, "DITANDATANGANI SECARA DIGITAL")

    oc.setFillColorRGB(0.06, 0.09, 0.16)
    oc.setFont("Helvetica-Bold", 8.2)
    oc.drawString(tx, y + stamp_h - 30, _potong(penandatangan, 26))

    oc.setFillColorRGB(0.12, 0.23, 0.37)
    oc.setFont("Helvetica", 7.2)
    oc.drawString(tx, y + stamp_h - 41, _potong(jabatan, 28))

    oc.setFillColorRGB(0.28, 0.33, 0.41)
    oc.setFont("Helvetica", 6.5)
    if nama_kegiatan.strip():
        oc.drawString(tx, y + stamp_h - 52, _potong(nama_kegiatan, 30))
    oc.drawString(tx, y + 10, f"Tgl: {waktu[:16].replace('T', ' ')} WIB")
    oc.setFont("Helvetica", 5.8)
    oc.drawString(tx, y + 3, f"ID: {id_pub[:18]}...")

    oc.save()
    ov_reader = PdfReader(io.BytesIO(ov_buf.getvalue()))
    halaman_akhir.merge_page(ov_reader.pages[0])

    out_buf = io.BytesIO()
    writer.write(out_buf)
    return out_buf.getvalue()


def _muat_font(ukuran: int, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    kandidat = (
        ["C:\\Windows\\Fonts\\segoeuib.ttf", "C:\\Windows\\Fonts\\arialbd.ttf"]
        if bold
        else ["C:\\Windows\\Fonts\\segoeui.ttf", "C:\\Windows\\Fonts\\arial.ttf"]
    )
    for path in kandidat:
        if os.path.isfile(path):
            try:
                return ImageFont.truetype(path, ukuran)
            except OSError:
                pass
    return ImageFont.load_default()


def _tempel_qr_ke_gambar(
    img_bytes: bytes,
    qr_pil: Image.Image,
    penandatangan: str,
    jabatan: str,
    waktu: str,
    posisi: str = "kanan_bawah",
) -> bytes:
    with Image.open(io.BytesIO(img_bytes)) as src:
        base = src.convert("RGBA")

    w, h = base.size
    stamp_w = max(280, min(int(w * 0.42), 460))
    stamp_h = int(stamp_w * 0.34)
    margin = max(14, int(min(w, h) * 0.03))

    if w < stamp_w + margin * 2 or h < stamp_h + margin * 2:
        baru = Image.new("RGBA", (max(w, stamp_w + 24), h + stamp_h + 24), (255, 255, 255, 255))
        baru.paste(base, (0, 0))
        base = baru
        w, h = base.size

    if posisi == "kiri_bawah":
        x, y = margin, h - stamp_h - margin
    elif posisi == "kanan_atas":
        x, y = w - stamp_w - margin, margin
    else:
        x, y = w - stamp_w - margin, h - stamp_h - margin

    draw = ImageDraw.Draw(base)
    draw.rounded_rectangle(
        [(x, y), (x + stamp_w, y + stamp_h)],
        radius=10,
        fill=(255, 255, 255, 245),
        outline=(30, 58, 95, 255),
        width=2,
    )

    qr_dim = stamp_h - 16
    qr_resized = qr_pil.resize((qr_dim, qr_dim), Image.Resampling.NEAREST)
    base.paste(qr_resized, (x + 8, y + 8))

    tx = x + qr_dim + 16
    f_badge = _muat_font(max(10, stamp_h // 9), bold=True)
    f_nama = _muat_font(max(12, stamp_h // 7), bold=True)
    f_sub = _muat_font(max(10, stamp_h // 9), bold=False)

    draw.text((tx, y + 10), "DITANDATANGANI DIGITAL", fill=(15, 41, 66, 255), font=f_badge)
    draw.text((tx, y + 12 + stamp_h // 5), _potong(penandatangan, 24), fill=(15, 23, 42, 255), font=f_nama)
    draw.text((tx, y + 14 + (stamp_h * 2) // 5), _potong(jabatan, 26), fill=(30, 58, 95, 255), font=f_sub)
    draw.text((tx, y + stamp_h - max(18, stamp_h // 5)), waktu[:16].replace("T", " "), fill=(71, 85, 105, 255), font=f_sub)

    out_buf = io.BytesIO()
    base.convert("RGB").save(out_buf, format="PNG")
    return out_buf.getvalue()


def _sisipkan_tanda_tangan(dokumen_ber_qr: bytes, meta: dict[str, Any]) -> bytes:
    payload_json = json.dumps(meta, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    payload_b64 = base64.b64encode(payload_json)
    return dokumen_ber_qr + MARKER_BEGIN + payload_b64 + MARKER_END


def _ekstrak_tanda_tangan(file_bytes: bytes) -> tuple[bytes, dict[str, Any]]:
    idx_begin = file_bytes.rfind(MARKER_BEGIN)
    if idx_begin == -1:
        raise ValueError(
            "Berkas ini tidak mengandung tanda tangan digital tersemat "
            "(belum ditandatangani atau file telah dimodifikasi/disimpan ulang)."
        )
    idx_end = file_bytes.find(MARKER_END, idx_begin + len(MARKER_BEGIN))
    if idx_end == -1 or idx_end + len(MARKER_END) != len(file_bytes):
        raise ValueError("Struktur blok tanda tangan digital di dalam berkas rusak atau telah dimanipulasi.")

    dokumen_ber_qr = file_bytes[:idx_begin]
    payload_b64 = file_bytes[idx_begin + len(MARKER_BEGIN) : idx_end]
    meta = json.loads(base64.b64decode(payload_b64, validate=True).decode("utf-8"))
    if not isinstance(meta, dict):
        raise ValueError("Metadata tanda tangan digital tidak valid.")
    return dokumen_ber_qr, meta


def buat_pasangan_kunci_bytes(nama_pemilik: str, password: str) -> dict[str, Any]:
    if not nama_pemilik.strip():
        raise ValueError("Nama pemilik kunci tidak boleh kosong.")
    if len(password) < MIN_PANJANG_PASSWORD:
        raise ValueError(f"Password minimal {MIN_PANJANG_PASSWORD} karakter.")

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=UKURAN_KUNCI_RSA,
    )
    public_key = private_key.public_key()

    enkripsi = serialization.BestAvailableEncryption(password.encode("utf-8"))
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=enkripsi,
    )
    pub_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    slug = buat_slug(nama_pemilik)
    return {
        "slug": slug,
        "nama_privat": f"{slug}_private.pem",
        "nama_publik": f"{slug}_public.pem",
        "privat_pem": priv_pem,
        "publik_pem": pub_pem,
        "id_kunci": id_kunci_publik(public_key),
    }


def tandatangani_dokumen_dengan_qr(
    data_berkas: bytes,
    nama_berkas: str,
    kunci_privat_pem: bytes,
    password: str,
    penandatangan: str,
    jabatan: str,
    nama_kegiatan: str = "",
    organisasi: str = "OSIS",
    posisi_qr: str = "kanan_bawah",
) -> dict[str, Any]:
    if not data_berkas:
        raise ValueError("Berkas yang akan ditandatangani kosong atau belum dipilih.")
    if not penandatangan.strip() or not jabatan.strip():
        raise ValueError("Nama penandatangan dan jabatan wajib diisi.")

    try:
        private_key = serialization.load_pem_private_key(
            kunci_privat_pem,
            password=password.encode("utf-8"),
        )
    except (ValueError, TypeError) as exc:
        raise ValueError("Password salah atau file kunci privat (.pem) tidak valid.") from exc

    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise ValueError("Kunci privat harus bertipe RSA.")

    nama_bersih = os.path.basename(nama_berkas) or "berkas.pdf"
    dasar, ekst = os.path.splitext(nama_bersih)
    ekst = ekst.lower()

    waktu_sah = datetime.now(WIB).isoformat(timespec="seconds")
    sha256_awal = hitung_sha256_bytes(data_berkas)
    id_pub = id_kunci_publik(private_key.public_key())

    qr_teks = _teks_untuk_qr(
        penandatangan.strip(),
        jabatan.strip(),
        nama_kegiatan.strip(),
        organisasi.strip(),
        waktu_sah,
        sha256_awal,
        id_pub,
    )
    qr_pil = _buat_qr_pil(qr_teks)

    if ekst == ".pdf":
        dokumen_ber_qr = _tempel_qr_ke_pdf(
            data_berkas,
            qr_pil,
            penandatangan.strip(),
            jabatan.strip(),
            nama_kegiatan.strip(),
            waktu_sah,
            id_pub,
            posisi=posisi_qr,
        )
        nama_output = f"{dasar}_disahkan.pdf"
        mime_output = "application/pdf"
    elif ekst == ".txt":
        pdf_konversi = _konversi_txt_ke_pdf(data_berkas)
        dokumen_ber_qr = _tempel_qr_ke_pdf(
            pdf_konversi,
            qr_pil,
            penandatangan.strip(),
            jabatan.strip(),
            nama_kegiatan.strip(),
            waktu_sah,
            id_pub,
            posisi=posisi_qr,
        )
        nama_output = f"{dasar}_disahkan.pdf"
        mime_output = "application/pdf"
    elif ekst in (".png", ".jpg", ".jpeg", ".webp"):
        dokumen_ber_qr = _tempel_qr_ke_gambar(
            data_berkas,
            qr_pil,
            penandatangan.strip(),
            jabatan.strip(),
            waktu_sah,
            posisi=posisi_qr,
        )
        nama_output = f"{dasar}_disahkan.png"
        mime_output = "image/png"
    else:
        raise ValueError(
            f"Format '{ekst or 'tanpa ekstensi'}' belum mendukung penempelan QR langsung. "
            "Silakan unggah berkas berformat PDF (.pdf), Gambar (.png/.jpg), atau Teks (.txt)."
        )

    meta: dict[str, Any] = {
        "versi": VERSI_FORMAT,
        "algoritma": ALGORITMA,
        "nama_berkas": nama_output,
        "nama_berkas_awal": nama_bersih,
        "ukuran_berkas": len(dokumen_ber_qr),
        "sha256": hitung_sha256_bytes(dokumen_ber_qr),
        "sha256_dokumen_awal": sha256_awal,
        "penandatangan": penandatangan.strip(),
        "jabatan": jabatan.strip(),
        "nama_kegiatan": nama_kegiatan.strip(),
        "organisasi": organisasi.strip(),
        "waktu": waktu_sah,
        "id_kunci_publik": id_pub,
    }

    sig_bytes = private_key.sign(
        _muatan_kanonik(meta),
        _padding_pss(),
        hashes.SHA256(),
    )
    meta["tanda_tangan"] = base64.b64encode(sig_bytes).decode("ascii")

    berkas_final = _sisipkan_tanda_tangan(dokumen_ber_qr, meta)
    return {
        "nama_file_output": nama_output,
        "mime_output": mime_output,
        "file_bytes": berkas_final,
        "metadata": meta,
    }


def verifikasi_dokumen_tersemat(
    file_bytes: bytes,
    kunci_publik_pem: bytes,
) -> HasilVerifikasi:
    if not file_bytes:
        return HasilVerifikasi(
            valid=False,
            status="TIDAK_VALID",
            alasan="Berkas yang diperiksa kosong atau belum diunggah.",
        )

    try:
        dokumen_ber_qr, meta = _ekstrak_tanda_tangan(file_bytes)
        sig_bytes = base64.b64decode(meta["tanda_tangan"], validate=True)
    except Exception as exc:
        return HasilVerifikasi(
            valid=False,
            status="TIDAK_VALID",
            alasan=str(exc),
        )

    if meta.get("algoritma") != ALGORITMA:
        return HasilVerifikasi(
            valid=False,
            status="TIDAK_VALID",
            alasan=f"Algoritma tidak didukung atau telah dimodifikasi: {meta.get('algoritma')}",
            info=meta,
        )

    try:
        public_key = serialization.load_pem_public_key(kunci_publik_pem)
        if not isinstance(public_key, rsa.RSAPublicKey):
            raise ValueError("Kunci publik bukan kunci RSA.")
    except Exception as exc:
        return HasilVerifikasi(
            valid=False,
            status="TIDAK_VALID",
            alasan=f"File kunci publik (.pem) rusak atau tidak valid: {exc}",
            info=meta,
        )

    id_pub = id_kunci_publik(public_key)
    sha_saat_ini = hitung_sha256_bytes(dokumen_ber_qr)

    if id_pub != meta.get("id_kunci_publik"):
        return HasilVerifikasi(
            valid=False,
            status="TIDAK_VALID",
            alasan="Kunci publik TIDAK COCOK dengan kunci yang dipakai saat menandatangani berkas.",
            info=meta,
            sha256_berkas_saat_ini=sha_saat_ini,
            id_kunci_publik=id_pub,
        )

    if sha_saat_ini != meta.get("sha256"):
        return HasilVerifikasi(
            valid=False,
            status="TIDAK_VALID",
            alasan="Isi berkas SUDAH BERUBAH setelah ditandatangani (hash SHA-256 tidak cocok).",
            info=meta,
            sha256_berkas_saat_ini=sha_saat_ini,
            id_kunci_publik=id_pub,
        )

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
            id_kunci_publik=id_pub,
        )
    except KeyError as exc:
        return HasilVerifikasi(
            valid=False,
            status="TIDAK_VALID",
            alasan=f"Metadata wajib pada tanda tangan hilang: {exc}",
            info=meta,
            sha256_berkas_saat_ini=sha_saat_ini,
            id_kunci_publik=id_pub,
        )

    return HasilVerifikasi(
        valid=True,
        status="VALID",
        alasan="Berkas ASLI, sah ditandatangani oleh pihak berwenang, dan belum pernah diubah.",
        info=meta,
        sha256_berkas_saat_ini=sha_saat_ini,
        id_kunci_publik=id_pub,
    )


# ==============================================================================
# PENYIMPANAN PORTAL (PENGAJUAN SISWA <-> PENGESAHAN KEPSEK/GURU)
# ==============================================================================
def inisialisasi_portal() -> None:
    os.makedirs(DIR_AJUAN, exist_ok=True)
    os.makedirs(DIR_DISAHKAN, exist_ok=True)
    os.makedirs(DIR_KEYS, exist_ok=True)

    with DB_LOCK:
        if not os.path.isfile(FILE_DB):
            with open(FILE_DB, "w", encoding="utf-8") as f:
                json.dump({"pengajuan": [], "pejabat": []}, f, indent=2, ensure_ascii=False)

        db = _baca_db_unsafe()
        if not db.get("pejabat"):
            pejabat_list = []
            for p in PEJABAT_DEFAULT:
                kunci = buat_pasangan_kunci_bytes(p["id"], p["password_demo"])
                priv_path = os.path.join(DIR_KEYS, f"{p['id']}_private.pem")
                pub_path = os.path.join(DIR_KEYS, f"{p['id']}_public.pem")
                with open(priv_path, "wb") as fp:
                    fp.write(kunci["privat_pem"])
                with open(pub_path, "wb") as fp:
                    fp.write(kunci["publik_pem"])
                pejabat_list.append(
                    {
                        "id": p["id"],
                        "nama": p["nama"],
                        "jabatan": p["jabatan"],
                        "id_kunci": kunci["id_kunci"],
                        "file_privat": f"{p['id']}_private.pem",
                        "file_publik": f"{p['id']}_public.pem",
                        "password_hint": p["password_demo"],
                    }
                )
            db["pejabat"] = pejabat_list
            _simpan_db_unsafe(db)


def _baca_db_unsafe() -> dict[str, Any]:
    with open(FILE_DB, "r", encoding="utf-8") as f:
        return json.load(f)


def _simpan_db_unsafe(db: dict[str, Any]) -> None:
    with open(FILE_DB, "w", encoding="utf-8") as f:
        json.dump(db, f, indent=2, ensure_ascii=False)


def _validasi_id(nilai: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_-]+", nilai):
        raise ValueError("ID tidak valid.")
    return nilai


def _mime_dari_nama(nama: str) -> str:
    ekst = os.path.splitext(nama)[1].lower()
    if ekst == ".pdf":
        return "application/pdf"
    if ekst == ".png":
        return "image/png"
    if ekst in (".jpg", ".jpeg"):
        return "image/jpeg"
    if ekst == ".txt":
        return "text/plain; charset=utf-8"
    return "application/octet-stream"


# ==============================================================================
# ANTARMUKA WEB PORTAL
# ==============================================================================
HTML_PAGE = r"""<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Portal Tanda Tangan Digital Sekolah</title>
  <style>
    :root {
      --bg: #f1f5f9;
      --surface: #ffffff;
      --navy: #0f2942;
      --navy-2: #1e3a5f;
      --primary: #2563eb;
      --primary-hover: #1d4ed8;
      --text: #0f172a;
      --muted: #475569;
      --border: #cbd5e1;
      --ok-bg: #dcfce7;
      --ok-text: #166534;
      --ok-border: #86efac;
      --warn-bg: #fef3c7;
      --warn-text: #92400e;
      --warn-border: #fcd34d;
      --err-bg: #fee2e2;
      --err-text: #991b1b;
      --err-border: #fca5a5;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }
    header {
      background: linear-gradient(135deg, var(--navy), var(--navy-2));
      color: #fff;
      padding: 20px 24px;
      box-shadow: 0 2px 10px rgba(15, 41, 66, 0.2);
    }
    .container { max-width: 1020px; margin: 0 auto; }
    header h1 { margin: 0; font-size: 1.35rem; font-weight: 700; }
    header p { margin: 5px 0 0; font-size: 0.9rem; color: #cbd5e1; }
    main { padding: 20px 16px 48px; }
    .flow-bar {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 10px;
      margin-bottom: 16px;
    }
    @media (max-width: 720px) { .flow-bar { grid-template-columns: 1fr; } }
    .flow-step {
      background: #fff;
      border: 1px solid #e2e8f0;
      border-radius: 10px;
      padding: 10px 12px;
      font-size: 0.84rem;
      color: var(--muted);
    }
    .flow-step strong { color: var(--navy); display: block; font-size: 0.88rem; }
    .tabs { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 16px; }
    .tab-btn {
      border: 1px solid var(--border);
      background: #e2e8f0;
      color: var(--text);
      padding: 10px 16px;
      border-radius: 10px;
      font-weight: 600;
      font-size: 0.92rem;
      cursor: pointer;
    }
    .tab-btn.active {
      background: var(--primary);
      color: #fff;
      border-color: var(--primary);
      box-shadow: 0 2px 6px rgba(37, 99, 235, 0.25);
    }
    .card {
      background: var(--surface);
      border: 1px solid #e2e8f0;
      border-radius: 14px;
      padding: 22px;
      box-shadow: 0 4px 16px rgba(15, 23, 42, 0.05);
      display: none;
    }
    .card.active { display: block; }
    .pov-badge {
      display: inline-block;
      font-size: 0.78rem;
      font-weight: 700;
      padding: 4px 10px;
      border-radius: 999px;
      margin-bottom: 8px;
    }
    .pov-siswa { background: #e0f2fe; color: #075985; }
    .pov-kepsek { background: #dbeafe; color: #1e40af; }
    .pov-ver { background: #fef3c7; color: #92400e; }
    .card h2 { margin: 0 0 6px; font-size: 1.15rem; }
    .desc { margin: 0 0 16px; color: var(--muted); font-size: 0.91rem; }
    .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
    @media (max-width: 700px) { .grid-2 { grid-template-columns: 1fr; } }
    .field { margin-bottom: 13px; }
    label { display: block; font-weight: 600; font-size: 0.87rem; margin-bottom: 5px; }
    input[type="text"], input[type="password"], input[type="file"], select {
      width: 100%;
      padding: 9px 11px;
      border: 1px solid var(--border);
      border-radius: 8px;
      font-size: 0.91rem;
      background: #fff;
    }
    input[type="file"] { padding: 7px; background: #f8fafc; }
    .btn-primary {
      width: 100%;
      background: var(--primary);
      color: #fff;
      border: none;
      border-radius: 10px;
      padding: 11px 16px;
      font-size: 0.95rem;
      font-weight: 700;
      cursor: pointer;
    }
    .btn-primary:hover { background: var(--primary-hover); }
    .btn-primary:disabled { opacity: 0.6; cursor: wait; }
    .btn-sm {
      display: inline-block;
      padding: 6px 11px;
      border-radius: 7px;
      border: 1px solid var(--border);
      background: #fff;
      color: var(--text);
      font-size: 0.82rem;
      font-weight: 600;
      cursor: pointer;
      text-decoration: none;
    }
    .btn-sm.primary { background: var(--primary); color: #fff; border-color: var(--primary); }
    .btn-sm.dark { background: #0f2942; color: #fff; border-color: #0f2942; }
    .btn-sm.ok { background: #15803d; color: #fff; border-color: #15803d; }
    .section-sep {
      margin: 22px 0 14px;
      padding-top: 18px;
      border-top: 1px solid #e2e8f0;
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
    }
    .section-sep h3 { margin: 0; font-size: 1.02rem; }
    .item-list { display: flex; flex-direction: column; gap: 10px; }
    .item-box {
      border: 1px solid #cbd5e1;
      border-radius: 10px;
      padding: 14px;
      background: #f8fafc;
    }
    .item-head {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 10px;
      flex-wrap: wrap;
    }
    .status-pill {
      display: inline-block;
      font-size: 0.76rem;
      font-weight: 700;
      padding: 3px 10px;
      border-radius: 999px;
    }
    .st-wait { background: var(--warn-bg); color: var(--warn-text); border: 1px solid var(--warn-border); }
    .st-done { background: var(--ok-bg); color: var(--ok-text); border: 1px solid var(--ok-border); }
    .item-meta { font-size: 0.85rem; color: var(--muted); margin-top: 6px; }
    .item-actions { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 10px; }
    .result-box { margin-top: 14px; border-radius: 10px; padding: 14px; display: none; }
    .result-box.ok { display: block; background: var(--ok-bg); border: 1px solid var(--ok-border); color: var(--ok-text); }
    .result-box.err { display: block; background: var(--err-bg); border: 1px solid var(--err-border); color: var(--err-text); }
    .result-title { font-weight: 800; font-size: 1rem; margin-bottom: 4px; }
    .info-demo {
      background: #eff6ff;
      border: 1px solid #bfdbfe;
      color: #1e3a8a;
      border-radius: 10px;
      padding: 10px 14px;
      font-size: 0.84rem;
      margin-bottom: 14px;
    }
    .sign-panel {
      margin-top: 12px;
      padding: 14px;
      border-radius: 10px;
      background: #fff;
      border: 1px solid #93c5fd;
    }
    .meta-table {
      width: 100%;
      border-collapse: collapse;
      margin-top: 10px;
      background: rgba(255, 255, 255, 0.9);
      border-radius: 8px;
      overflow: hidden;
      color: var(--text);
      font-size: 0.85rem;
    }
    .meta-table td {
      padding: 6px 10px;
      border-bottom: 1px solid #e2e8f0;
      vertical-align: top;
      word-break: break-all;
    }
    .meta-table td:first-child { width: 185px; font-weight: 600; color: var(--muted); word-break: normal; }
    .modal-backdrop {
      position: fixed;
      inset: 0;
      background: rgba(15, 23, 42, 0.65);
      display: none;
      align-items: center;
      justify-content: center;
      padding: 16px;
      z-index: 50;
    }
    .modal-backdrop.open { display: flex; }
    .modal-card {
      background: #fff;
      width: 100%;
      max-width: 820px;
      border-radius: 12px;
      overflow: hidden;
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.35);
    }
    .modal-top {
      background: var(--navy);
      color: #fff;
      padding: 12px 16px;
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    .modal-body { padding: 12px; max-height: 78vh; overflow: auto; }
    .modal-body iframe { width: 100%; height: 68vh; border: none; }
    .modal-body img { max-width: 100%; display: block; margin: 0 auto; }
  </style>
</head>
<body>
  <header>
    <div class="container">
      <h1>Portal Pengesahan Berkas Sekolah — Digital Signature</h1>
      <p>RSA-3072 + RSA-PSS + SHA-256 &nbsp;|&nbsp; Pengajuan OSIS → Pengesahan Kepala Sekolah / Guru (QR Code) → Verifikasi</p>
    </div>
  </header>

  <main class="container">
    <div class="flow-bar">
      <div class="flow-step"><strong>1. Siswa / OSIS Mengajukan</strong>Unggah proposal acara untuk dimintakan pengesahan.</div>
      <div class="flow-step"><strong>2. Kepsek / Guru Mengesahkan</strong>Tandatangani ajuan; QR Code menempel di berkas &amp; terkirim ke Siswa.</div>
      <div class="flow-step"><strong>3. Siswa &amp; Pemeriksa Memverifikasi</strong>Unduh berkas ber-QR &amp; cek keasliannya secara kriptografis.</div>
    </div>

    <div class="tabs">
      <button class="tab-btn active" id="tabbtn-siswa" onclick="bukaTab('siswa', this)">1. Portal Siswa / OSIS</button>
      <button class="tab-btn" id="tabbtn-kepsek" onclick="bukaTab('kepsek', this)">2. Portal Penandatangan (Kepsek / Guru)</button>
      <button class="tab-btn" id="tabbtn-verify" onclick="bukaTab('verify', this)">3. Verifikasi Keaslian Berkas</button>
    </div>

    <!-- TAB 1: PORTAL SISWA / OSIS -->
    <section id="tab-siswa" class="card active">
      <span class="pov-badge pov-siswa">POV: Siswa / Organisasi (OSIS)</span>
      <h2>Ajukan Berkas Kegiatan untuk Pengesahan</h2>
      <p class="desc">Unggah proposal/surat acara (<strong>PDF</strong>, <strong>PNG/JPG</strong>, atau <strong>TXT</strong>). Setelah disahkan Kepala Sekolah atau Guru Penanggung Jawab, file berkas ber-QR Code langsung muncul di daftar bawah untuk Anda unduh.</p>

      <form id="form-ajukan">
        <div class="grid-2">
          <div class="field">
            <label for="aj-nama">Nama Pengaju / Ketua Panitia</label>
            <input type="text" id="aj-nama" name="pengaju" placeholder="Contoh: Rina Putri (Ketua OSIS)" required />
          </div>
          <div class="field">
            <label for="aj-org">Organisasi</label>
            <input type="text" id="aj-org" name="organisasi" value="OSIS" required />
          </div>
        </div>
        <div class="grid-2">
          <div class="field">
            <label for="aj-kegiatan">Nama Acara / Kegiatan</label>
            <input type="text" id="aj-kegiatan" name="nama_kegiatan" placeholder="Contoh: Pentas Seni & Bakti Sosial 2026" required />
          </div>
          <div class="field">
            <label for="aj-tujuan">Dimintakan Pengesahan Kepada</label>
            <select id="aj-tujuan" name="tujuan_pejabat_id"></select>
          </div>
        </div>
        <div class="field">
          <label for="aj-berkas">Berkas Proposal / Surat (PDF / PNG / JPG / TXT)</label>
          <input type="file" id="aj-berkas" name="berkas" accept=".pdf,.png,.jpg,.jpeg,.webp,.txt" required />
        </div>
        <button type="submit" class="btn-primary" id="btn-ajukan">Kirim Pengajuan Pengesahan</button>
      </form>
      <div id="res-ajukan" class="result-box"></div>

      <div class="section-sep">
        <h3>Daftar Berkas Pengajuan &amp; Hasil Ber-QR Siswa</h3>
        <button type="button" class="btn-sm" onclick="muatPortal()">Refresh Daftar</button>
      </div>
      <div id="list-siswa" class="item-list"></div>
    </section>

    <!-- TAB 2: PORTAL PENANDATANGAN (KEPSEK / GURU) -->
    <section id="tab-kepsek" class="card">
      <span class="pov-badge pov-kepsek">POV: Kepala Sekolah / Guru Penanggung Jawab</span>
      <h2>Daftar Pengajuan Masuk &amp; Aksi Penandatanganan</h2>
      <p class="desc">Periksa pengajuan berkas dari siswa/OSIS lalu tandatangani menggunakan <strong>Kunci Privat</strong>. Hasil berkas yang sudah ditempeli QR Code otomatis dikirim ke daftar berkas Siswa/OSIS.</p>

      <div class="info-demo" id="info-kunci-demo">Memuat daftar kunci pejabat...</div>
      <div id="list-kepsek" class="item-list"></div>

      <div class="section-sep">
        <h3>Tambah Pasangan Kunci Pejabat Baru (Opsional)</h3>
      </div>
      <form id="form-keygen">
        <div class="grid-2">
          <div class="field">
            <label for="kg-nama">Nama Lengkap Pejabat</label>
            <input type="text" id="kg-nama" name="nama" placeholder="Contoh: Drs. Ahmad Fauzi" required />
          </div>
          <div class="field">
            <label for="kg-jabatan">Jabatan</label>
            <input type="text" id="kg-jabatan" name="jabatan" placeholder="Contoh: Wakil Kepala Sekolah" required />
          </div>
        </div>
        <div class="grid-2">
          <div class="field">
            <label for="kg-pw1">Password Kunci Privat (min. 8 karakter)</label>
            <input type="password" id="kg-pw1" name="password" minlength="8" required />
          </div>
          <div class="field">
            <label for="kg-pw2">Ulangi Password</label>
            <input type="password" id="kg-pw2" name="konfirmasi" minlength="8" required />
          </div>
        </div>
        <button type="submit" class="btn-primary" id="btn-keygen">Buat &amp; Daftarkan Kunci Pejabat Baru</button>
      </form>
      <div id="res-keygen" class="result-box"></div>
    </section>

    <!-- TAB 3: VERIFIKASI BERKAS -->
    <section id="tab-verify" class="card">
      <span class="pov-badge pov-ver">POV: Siswa / OSIS / Pihak Pemeriksa</span>
      <h2>Verifikasi Keaslian Berkas Ber-QR</h2>
      <p class="desc">Unggah berkas yang sudah disahkan (<code>_disahkan.pdf</code> / <code>_disahkan.png</code>) lalu pilih Kunci Publik penandatangan resmi sekolah (atau unggah file <code>_public.pem</code>) untuk memastikan berkas asli dan tidak pernah diubah.</p>

      <form id="form-verify">
        <div class="field">
          <label for="ver-berkas">1. Berkas yang Sudah Disahkan (<code>_disahkan.pdf</code> / <code>.png</code>)</label>
          <input type="file" id="ver-berkas" name="berkas" accept=".pdf,.png" required />
        </div>
        <div class="grid-2">
          <div class="field">
            <label for="ver-pejabat">2. Pilih Kunci Publik Penandatangan Sekolah</label>
            <select id="ver-pejabat" name="pejabat_id"></select>
          </div>
          <div class="field">
            <label for="ver-publik">Atau Unggah File <code>_public.pem</code> Manual (Opsional)</label>
            <input type="file" id="ver-publik" name="kunci_publik" accept=".pem" />
          </div>
        </div>
        <button type="submit" class="btn-primary" id="btn-verify">Verifikasi Keaslian Berkas</button>
      </form>
      <div id="res-verify" class="result-box"></div>
    </section>
  </main>

  <!-- MODAL PREVIEW BERKAS -->
  <div id="modal-preview" class="modal-backdrop" onclick="if(event.target===this) tutupModal()">
    <div class="modal-card">
      <div class="modal-top">
        <strong id="modal-title">Preview Berkas</strong>
        <button type="button" class="btn-sm" onclick="tutupModal()">Tutup</button>
      </div>
      <div class="modal-body" id="modal-body"></div>
    </div>
  </div>

  <script>
    let portalData = { pengajuan: [], pejabat: [] };
    let activeSignId = null;

    function bukaTab(id, btn) {
      document.querySelectorAll('.card').forEach(c => c.classList.remove('active'));
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
      document.getElementById('tab-' + id).classList.add('active');
      if (btn) btn.classList.add('active');
    }

    function esc(str) {
      const div = document.createElement('div');
      div.textContent = str ?? '';
      return div.innerHTML;
    }

    async function fetchJson(url, opts = {}) {
      let resp;
      try {
        resp = await fetch(url, opts);
      } catch (_) {
        throw new Error('Tidak dapat terhubung ke server Python (127.0.0.1:5000). Pastikan "python ttd_digital_web.py" masih berjalan.');
      }
      const data = await resp.json().catch(() => ({}));
      return { resp, data };
    }

    function renderMetaTable(info, extraRows = []) {
      if (!info) return '';
      const rows = [
        ['Berkas Disahkan', `${info.nama_berkas || '-'} (${info.ukuran_berkas || 0} byte)`],
        ['Kegiatan / Acara', info.nama_kegiatan || '-'],
        ['Organisasi', info.organisasi || '-'],
        ['Penandatangan', `${info.penandatangan || '-'} (${info.jabatan || '-'})`],
        ['Waktu Pengesahan', info.waktu || '-'],
        ['Algoritma', info.algoritma || '-'],
        ['SHA-256 (di TTD)', info.sha256 || '-'],
        ...extraRows,
        ['ID Kunci Publik (TTD)', info.id_kunci_publik || '-']
      ];
      return `<table class="meta-table">${rows.map(([k, v]) =>
        `<tr><td>${esc(k)}</td><td><code>${esc(v)}</code></td></tr>`
      ).join('')}</table>`;
    }

    function bukaPreview(url, judul, namaFile) {
      document.getElementById('modal-title').textContent = judul;
      const body = document.getElementById('modal-body');
      const isImg = /\.(png|jpg|jpeg|webp)$/i.test(namaFile);
      body.innerHTML = isImg
        ? `<img src="${url}" alt="Preview Berkas" />`
        : `<iframe src="${url}" title="Preview Berkas"></iframe>`;
      document.getElementById('modal-preview').classList.add('open');
    }

    function tutupModal() {
      document.getElementById('modal-preview').classList.remove('open');
      document.getElementById('modal-body').innerHTML = '';
    }

    async function muatPortal() {
      try {
        const { resp, data } = await fetchJson('/api/portal/state');
        if (!resp.ok) return;
        portalData = data;
        isiSelectPejabat();
        renderDaftarSiswa();
        renderDaftarKepsek();
      } catch (err) {
        console.error(err);
      }
    }

    function isiSelectPejabat() {
      const selTujuan = document.getElementById('aj-tujuan');
      const selVer = document.getElementById('ver-pejabat');
      const prevTujuan = selTujuan.value;
      const prevVer = selVer.value;

      const opsi = portalData.pejabat.map(p =>
        `<option value="${esc(p.id)}">${esc(p.jabatan)} — ${esc(p.nama)}</option>`
      ).join('');
      selTujuan.innerHTML = opsi;
      selVer.innerHTML = opsi + `<option value="">-- Gunakan File _public.pem Manual --</option>`;

      if (prevTujuan) selTujuan.value = prevTujuan;
      if (prevVer !== undefined && prevVer !== '') selVer.value = prevVer;

      const demoHtml = portalData.pejabat.map(p =>
        `<strong>${esc(p.jabatan)}</strong> (${esc(p.nama)}) — Password kunci: <code>${esc(p.password_hint || 'sesuai yang dibuat')}</code> | <a href="/api/keys/${esc(p.id)}/public" download>Download Public Key</a>`
      ).join('<br/>');
      document.getElementById('info-kunci-demo').innerHTML =
        `<div><strong>Kunci Pejabat Sekolah Terdaftar:</strong></div>${demoHtml}`;
    }

    function renderDaftarSiswa() {
      const box = document.getElementById('list-siswa');
      if (!portalData.pengajuan.length) {
        box.innerHTML = '<div class="item-box">Belum ada berkas yang diajukan. Silakan ajukan berkas acara OSIS lewat form di atas.</div>';
        return;
      }

      box.innerHTML = portalData.pengajuan.map(item => {
        const sudah = item.status === 'SUDAH_DISAHKAN';
        const badge = sudah
          ? `<span class="status-pill st-done">SUDAH DISAHKAN (QR TERLAMPIR)</span>`
          : `<span class="status-pill st-wait">MENUNGGU PENGESAHAN</span>`;

        const aksi = sudah
          ? `
            <a class="btn-sm ok" href="/api/pengajuan/${esc(item.id)}/download/disahkan" download>Download Berkas Ber-QR (${esc(item.nama_file_disahkan)})</a>
            <button type="button" class="btn-sm dark" onclick="bukaPreview('/api/pengajuan/${esc(item.id)}/preview/disahkan', 'Preview Berkas Disahkan (Ber-QR)', '${esc(item.nama_file_disahkan)}')">Lihat QR di Berkas</button>
            <a class="btn-sm" href="/api/keys/${esc(item.pejabat_penandatangan_id)}/public" download>Download Public Key</a>
            <button type="button" class="btn-sm primary" onclick="verifikasiOtomatis('${esc(item.id)}')">Verifikasi Sekarang</button>
          `
          : `<a class="btn-sm" href="/api/pengajuan/${esc(item.id)}/download/asli" download>Lihat Berkas Diajukan (${esc(item.nama_file_asli)})</a>`;

        return `
          <div class="item-box">
            <div class="item-head">
              <div>
                <strong>${esc(item.nama_kegiatan)}</strong> (${esc(item.organisasi)})<br/>
                <span class="item-meta">Pengaju: ${esc(item.pengaju)} | Tujuan: ${esc(item.tujuan_label)} | Diajukan: ${esc(item.waktu_ajuan)}</span>
                ${sudah ? `<div class="item-meta">Disahkan oleh: <strong>${esc(item.penandatangan)} (${esc(item.jabatan)})</strong> pada ${esc(item.waktu_sah)}</div>` : ''}
              </div>
              ${badge}
            </div>
            <div class="item-actions">${aksi}</div>
            <div id="ver-inline-${esc(item.id)}" class="result-box"></div>
          </div>
        `;
      }).join('');
    }

    function renderDaftarKepsek() {
      const box = document.getElementById('list-kepsek');
      if (!portalData.pengajuan.length) {
        box.innerHTML = '<div class="item-box">Belum ada pengajuan masuk dari siswa/OSIS.</div>';
        return;
      }

      box.innerHTML = portalData.pengajuan.map(item => {
        const sudah = item.status === 'SUDAH_DISAHKAN';
        const badge = sudah
          ? `<span class="status-pill st-done">SUDAH DISAHKAN</span>`
          : `<span class="status-pill st-wait">MENUNGGU TANDA TANGAN</span>`;

        const opsiPejabat = portalData.pejabat.map(p =>
          `<option value="${esc(p.id)}" ${p.id === item.tujuan_pejabat_id ? 'selected' : ''}>${esc(p.jabatan)} — ${esc(p.nama)}</option>`
        ).join('');

        const formSign = (!sudah && activeSignId === item.id)
          ? `
            <form class="sign-panel" onsubmit="prosesTandatangan(event, '${esc(item.id)}')">
              <strong>Konfirmasi Penandatanganan &amp; Tempel QR Code</strong>
              <div class="grid-2" style="margin-top:10px;">
                <div class="field">
                  <label>Penandatangan (Kunci Tersimpan)</label>
                  <select name="pejabat_id">${opsiPejabat}</select>
                </div>
                <div class="field">
                  <label>Password Kunci Privat</label>
                  <input type="password" name="password" placeholder="Contoh: Kepsek#2026" required />
                </div>
              </div>
              <div class="grid-2">
                <div class="field">
                  <label>Posisi QR Code di Berkas</label>
                  <select name="posisi_qr">
                    <option value="kanan_bawah">Pojok Kanan Bawah (Halaman Terakhir)</option>
                    <option value="kiri_bawah">Pojok Kiri Bawah (Halaman Terakhir)</option>
                    <option value="kanan_atas">Pojok Kanan Atas (Halaman Terakhir)</option>
                  </select>
                </div>
                <div class="field">
                  <label>Atau Upload Kunci Privat Manual (.pem)</label>
                  <input type="file" name="kunci_privat" accept=".pem" />
                </div>
              </div>
              <div class="item-actions">
                <button type="submit" class="btn-sm ok">Sahkan &amp; Kirim Berkas Ber-QR ke Siswa</button>
                <button type="button" class="btn-sm" onclick="activeSignId=null; renderDaftarKepsek()">Batal</button>
              </div>
              <div id="sign-err-${esc(item.id)}" class="result-box"></div>
            </form>
          `
          : '';

        return `
          <div class="item-box">
            <div class="item-head">
              <div>
                <strong>${esc(item.nama_kegiatan)}</strong> (${esc(item.organisasi)})<br/>
                <span class="item-meta">Pengaju: ${esc(item.pengaju)} | Berkas: ${esc(item.nama_file_asli)} | Tujuan: ${esc(item.tujuan_label)}</span>
              </div>
              ${badge}
            </div>
            <div class="item-actions">
              <button type="button" class="btn-sm" onclick="bukaPreview('/api/pengajuan/${esc(item.id)}/preview/asli', 'Berkas Asli dari Siswa', '${esc(item.nama_file_asli)}')">Lihat Berkas Asli</button>
              ${!sudah
                ? `<button type="button" class="btn-sm primary" onclick="activeSignId='${esc(item.id)}'; renderDaftarKepsek()">Tandatangani &amp; Tempel QR</button>`
                : `<button type="button" class="btn-sm dark" onclick="bukaPreview('/api/pengajuan/${esc(item.id)}/preview/disahkan', 'Hasil Berkas Ber-QR', '${esc(item.nama_file_disahkan)}')">Lihat Hasil Ber-QR</button>`}
            </div>
            ${formSign}
          </div>
        `;
      }).join('');
    }

    // 1. SUBMIT AJUAN SISWA
    document.getElementById('form-ajukan').addEventListener('submit', async (e) => {
      e.preventDefault();
      const btn = document.getElementById('btn-ajukan');
      const box = document.getElementById('res-ajukan');
      btn.disabled = true;
      btn.textContent = 'Mengirim pengajuan...';
      try {
        const fd = new FormData(e.target);
        const { resp, data } = await fetchJson('/api/pengajuan', { method: 'POST', body: fd });
        if (!resp.ok || !data.ok) throw new Error(data.error || 'Gagal mengirim pengajuan.');
        box.className = 'result-box ok';
        box.innerHTML = `<div class="result-title">PENGAJUAN BERHASIL DIKIRIM</div><div>Berkas masuk ke antrean <strong>${esc(data.item.tujuan_label)}</strong> untuk ditandatangani.</div>`;
        e.target.reset();
        await muatPortal();
      } catch (err) {
        box.className = 'result-box err';
        box.innerHTML = `<div class="result-title">GAGAL MENGAJUKAN</div><div>${esc(err.message)}</div>`;
      } finally {
        btn.disabled = false;
        btn.textContent = 'Kirim Pengajuan Pengesahan';
      }
    });

    // 2. PROSES TANDATANGAN OLEH KEPSEK/GURU
    async function prosesTandatangan(e, ajuanId) {
      e.preventDefault();
      const form = e.target;
      const errBox = document.getElementById('sign-err-' + ajuanId);
      const submitBtn = form.querySelector('button[type="submit"]');
      submitBtn.disabled = true;
      submitBtn.textContent = 'Menempelkan QR & menandatangani...';
      try {
        const fd = new FormData(form);
        const { resp, data } = await fetchJson(`/api/pengajuan/${ajuanId}/sign`, { method: 'POST', body: fd });
        if (!resp.ok || !data.ok) throw new Error(data.error || 'Gagal menandatangani berkas.');
        activeSignId = null;
        await muatPortal();
      } catch (err) {
        errBox.className = 'result-box err';
        errBox.innerHTML = `<div class="result-title">GAGAL MENANDATANGANI</div><div>${esc(err.message)}</div>`;
      } finally {
        submitBtn.disabled = false;
        submitBtn.textContent = 'Sahkan & Kirim Berkas Ber-QR ke Siswa';
      }
    }

    // 3. VERIFIKASI OTOMATIS DARI PORTAL SISWA
    async function verifikasiOtomatis(ajuanId) {
      const box = document.getElementById('ver-inline-' + ajuanId);
      try {
        const { resp, data } = await fetchJson(`/api/pengajuan/${ajuanId}/verify`, { method: 'POST' });
        if (!resp.ok) throw new Error(data.error || 'Gagal memverifikasi.');
        box.className = 'result-box ' + (data.valid ? 'ok' : 'err');
        box.innerHTML = `
          <div class="result-title">${data.valid ? 'VALID — Berkas Ber-QR Asli & Sah' : 'TIDAK VALID'}</div>
          <div>${esc(data.alasan)}</div>
          ${renderMetaTable(data.info)}
        `;
      } catch (err) {
        box.className = 'result-box err';
        box.innerHTML = `<div class="result-title">ERROR</div><div>${esc(err.message)}</div>`;
      }
    }

    // 4. VERIFIKASI FILE UPLOAD MANUAL (TAB 3)
    document.getElementById('form-verify').addEventListener('submit', async (e) => {
      e.preventDefault();
      const btn = document.getElementById('btn-verify');
      const box = document.getElementById('res-verify');
      btn.disabled = true;
      btn.textContent = 'Memverifikasi...';
      try {
        const fd = new FormData(e.target);
        const { resp, data } = await fetchJson('/api/verify', { method: 'POST', body: fd });
        if (!resp.ok) throw new Error(data.error || 'Gagal memverifikasi berkas.');
        box.className = 'result-box ' + (data.valid ? 'ok' : 'err');
        const extra = [];
        if (data.sha256_berkas_saat_ini) extra.push(['SHA-256 (Berkas Ini)', data.sha256_berkas_saat_ini]);
        if (data.id_kunci_publik) extra.push(['ID Kunci Publik (Cek)', data.id_kunci_publik]);
        box.innerHTML = `
          <div class="result-title">${data.valid ? 'VALID — Berkas ASLI dan SAH Ditandatangani' : 'TIDAK VALID — Verifikasi Gagal / Terindikasi Manipulasi'}</div>
          <div>${esc(data.alasan)}</div>
          ${renderMetaTable(data.info, extra)}
        `;
      } catch (err) {
        box.className = 'result-box err';
        box.innerHTML = `<div class="result-title">ERROR VERIFIKASI</div><div>${esc(err.message)}</div>`;
      } finally {
        btn.disabled = false;
        btn.textContent = 'Verifikasi Keaslian Berkas';
      }
    });

    // 5. BUAT KUNCI PEJABAT BARU
    document.getElementById('form-keygen').addEventListener('submit', async (e) => {
      e.preventDefault();
      const btn = document.getElementById('btn-keygen');
      const box = document.getElementById('res-keygen');
      if (document.getElementById('kg-pw1').value !== document.getElementById('kg-pw2').value) {
        box.className = 'result-box err';
        box.innerHTML = '<div class="result-title">PASSWORD TIDAK COCOK</div><div>Password dan ulangi password harus sama.</div>';
        return;
      }
      btn.disabled = true;
      btn.textContent = 'Membuat kunci RSA-3072...';
      try {
        const fd = new FormData(e.target);
        const { resp, data } = await fetchJson('/api/keys', { method: 'POST', body: fd });
        if (!resp.ok || !data.ok) throw new Error(data.error || 'Gagal membuat kunci.');
        box.className = 'result-box ok';
        box.innerHTML = `<div class="result-title">KUNCI PEJABAT BARU BERHASIL DIDAFTARKAN</div><div>ID Kunci Publik: <code>${esc(data.pejabat.id_kunci)}</code></div>`;
        e.target.reset();
        await muatPortal();
      } catch (err) {
        box.className = 'result-box err';
        box.innerHTML = `<div class="result-title">GAGAL MEMBUAT KUNCI</div><div>${esc(err.message)}</div>`;
      } finally {
        btn.disabled = false;
        btn.textContent = 'Buat & Daftarkan Kunci Pejabat Baru';
      }
    });

    muatPortal();
  </script>
</body>
</html>
"""


# ==============================================================================
# ROUTE FLASK PORTAL
# ==============================================================================
@app.get("/")
def index() -> str:
    return render_template_string(HTML_PAGE)


@app.get("/api/portal/state")
def api_portal_state() -> Response:
    with DB_LOCK:
        db = _baca_db_unsafe()
    return jsonify(
        {
            "pengajuan": list(reversed(db.get("pengajuan", []))),
            "pejabat": db.get("pejabat", []),
        }
    )


@app.post("/api/pengajuan")
def api_buat_pengajuan() -> tuple[Response, int] | Response:
    try:
        berkas = request.files.get("berkas")
        if not berkas or not berkas.filename:
            raise ValueError("Berkas proposal/surat wajib diunggah.")

        nama_asli = os.path.basename(berkas.filename)
        ekst = os.path.splitext(nama_asli)[1].lower()
        if ekst not in (".pdf", ".png", ".jpg", ".jpeg", ".webp", ".txt"):
            raise ValueError("Format berkas harus PDF, PNG/JPG/WEBP, atau TXT.")

        pengaju = request.form.get("pengaju", "").strip()
        organisasi = request.form.get("organisasi", "OSIS").strip() or "OSIS"
        nama_kegiatan = request.form.get("nama_kegiatan", "").strip()
        tujuan_id = _validasi_id(request.form.get("tujuan_pejabat_id", "").strip())
        if not pengaju or not nama_kegiatan:
            raise ValueError("Nama pengaju dan nama kegiatan wajib diisi.")

        data_bytes = berkas.read()
        if not data_bytes:
            raise ValueError("Berkas yang diunggah kosong.")

        ajuan_id = f"AJU-{datetime.now(WIB).strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6]}"
        file_asli_disk = f"{ajuan_id}_{buat_slug(os.path.splitext(nama_asli)[0])}{ekst}"
        with open(os.path.join(DIR_AJUAN, file_asli_disk), "wb") as f:
            f.write(data_bytes)

        with DB_LOCK:
            db = _baca_db_unsafe()
            pejabat = next((p for p in db["pejabat"] if p["id"] == tujuan_id), None)
            if not pejabat:
                raise ValueError("Pejabat tujuan pengesahan tidak ditemukan.")

            item = {
                "id": ajuan_id,
                "pengaju": pengaju,
                "organisasi": organisasi,
                "nama_kegiatan": nama_kegiatan,
                "tujuan_pejabat_id": pejabat["id"],
                "tujuan_label": f"{pejabat['jabatan']} ({pejabat['nama']})",
                "nama_file_asli": nama_asli,
                "file_asli_disk": file_asli_disk,
                "waktu_ajuan": datetime.now(WIB).strftime("%Y-%m-%d %H:%M WIB"),
                "status": "MENUNGGU_PENGESAHAN",
                "nama_file_disahkan": None,
                "file_disahkan_disk": None,
                "penandatangan": None,
                "jabatan": None,
                "pejabat_penandatangan_id": None,
                "waktu_sah": None,
            }
            db["pengajuan"].append(item)
            _simpan_db_unsafe(db)

        return jsonify({"ok": True, "item": item})
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@app.post("/api/pengajuan/<ajuan_id>/sign")
def api_tandatangani_pengajuan(ajuan_id: str) -> tuple[Response, int] | Response:
    try:
        ajuan_id = _validasi_id(ajuan_id)
        password = request.form.get("password", "")
        posisi_qr = request.form.get("posisi_qr", "kanan_bawah")
        pejabat_id = request.form.get("pejabat_id", "").strip()
        kunci_upload = request.files.get("kunci_privat")

        with DB_LOCK:
            db = _baca_db_unsafe()
            item = next((x for x in db["pengajuan"] if x["id"] == ajuan_id), None)
            if not item:
                raise ValueError("Data pengajuan tidak ditemukan.")
            pejabat = next((p for p in db["pejabat"] if p["id"] == pejabat_id), None)

        if kunci_upload and kunci_upload.filename:
            kunci_privat_pem = kunci_upload.read()
            penandatangan = pejabat["nama"] if pejabat else "Pejabat Sekolah"
            jabatan = pejabat["jabatan"] if pejabat else "Penandatangan"
        else:
            if not pejabat:
                raise ValueError("Pejabat penandatangan tidak ditemukan.")
            with open(os.path.join(DIR_KEYS, pejabat["file_privat"]), "rb") as fk:
                kunci_privat_pem = fk.read()
            penandatangan = pejabat["nama"]
            jabatan = pejabat["jabatan"]

        with open(os.path.join(DIR_AJUAN, item["file_asli_disk"]), "rb") as fa:
            data_asli = fa.read()

        res = tandatangani_dokumen_dengan_qr(
            data_berkas=data_asli,
            nama_berkas=item["nama_file_asli"],
            kunci_privat_pem=kunci_privat_pem,
            password=password,
            penandatangan=penandatangan,
            jabatan=jabatan,
            nama_kegiatan=item["nama_kegiatan"],
            organisasi=item["organisasi"],
            posisi_qr=posisi_qr,
        )

        ekst_out = os.path.splitext(res["nama_file_output"])[1]
        file_disahkan_disk = f"{ajuan_id}_disahkan{ekst_out}"
        with open(os.path.join(DIR_DISAHKAN, file_disahkan_disk), "wb") as fo:
            fo.write(res["file_bytes"])

        with DB_LOCK:
            db = _baca_db_unsafe()
            target = next((x for x in db["pengajuan"] if x["id"] == ajuan_id), None)
            if not target:
                raise ValueError("Pengajuan hilang saat menyimpan.")
            target["status"] = "SUDAH_DISAHKAN"
            target["nama_file_disahkan"] = res["nama_file_output"]
            target["file_disahkan_disk"] = file_disahkan_disk
            target["penandatangan"] = penandatangan
            target["jabatan"] = jabatan
            target["pejabat_penandatangan_id"] = pejabat["id"] if pejabat else None
            target["waktu_sah"] = res["metadata"]["waktu"]
            _simpan_db_unsafe(db)

        return jsonify({"ok": True, "item": target, "metadata": res["metadata"]})
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@app.get("/api/pengajuan/<ajuan_id>/<mode>/<jenis>")
def api_ambil_berkas(ajuan_id: str, mode: str, jenis: str):
    try:
        ajuan_id = _validasi_id(ajuan_id)
        with DB_LOCK:
            db = _baca_db_unsafe()
            item = next((x for x in db["pengajuan"] if x["id"] == ajuan_id), None)
        if not item:
            return jsonify({"error": "Pengajuan tidak ditemukan."}), 404

        if jenis == "asli":
            path = os.path.join(DIR_AJUAN, item["file_asli_disk"])
            nama_dl = item["nama_file_asli"]
        elif jenis == "disahkan" and item.get("file_disahkan_disk"):
            path = os.path.join(DIR_DISAHKAN, item["file_disahkan_disk"])
            nama_dl = item["nama_file_disahkan"]
        else:
            return jsonify({"error": "Berkas belum tersedia."}), 404

        with open(path, "rb") as fp:
            data_file = fp.read()
        return send_file(
            io.BytesIO(data_file),
            mimetype=_mime_dari_nama(nama_dl),
            as_attachment=(mode == "download"),
            download_name=nama_dl,
        )
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400


@app.post("/api/pengajuan/<ajuan_id>/verify")
def api_verifikasi_pengajuan(ajuan_id: str) -> tuple[Response, int] | Response:
    try:
        ajuan_id = _validasi_id(ajuan_id)
        with DB_LOCK:
            db = _baca_db_unsafe()
            item = next((x for x in db["pengajuan"] if x["id"] == ajuan_id), None)
            if not item or not item.get("file_disahkan_disk"):
                raise ValueError("Berkas yang sudah disahkan belum tersedia.")
            pejabat = next((p for p in db["pejabat"] if p["id"] == item.get("pejabat_penandatangan_id")), None)
            if not pejabat:
                raise ValueError("Kunci publik penandatangan tidak terdaftar.")

        with open(os.path.join(DIR_DISAHKAN, item["file_disahkan_disk"]), "rb") as fd:
            file_bytes = fd.read()
        with open(os.path.join(DIR_KEYS, pejabat["file_publik"]), "rb") as fp:
            pub_pem = fp.read()

        hasil = verifikasi_dokumen_tersemat(file_bytes, pub_pem)
        return jsonify(asdict(hasil))
    except Exception as exc:
        return jsonify({"valid": False, "status": "TIDAK_VALID", "error": str(exc), "alasan": str(exc)}), 400


@app.post("/api/verify")
def api_verify_manual() -> tuple[Response, int] | Response:
    try:
        berkas_file = request.files.get("berkas")
        pub_file = request.files.get("kunci_publik")
        pejabat_id = request.form.get("pejabat_id", "").strip()
        if not berkas_file:
            raise ValueError("Berkas yang akan diverifikasi wajib diunggah.")

        if pub_file and pub_file.filename:
            pub_pem = pub_file.read()
        elif pejabat_id:
            pejabat_id = _validasi_id(pejabat_id)
            with DB_LOCK:
                db = _baca_db_unsafe()
                pejabat = next((p for p in db["pejabat"] if p["id"] == pejabat_id), None)
            if not pejabat:
                raise ValueError("Kunci publik pejabat tidak ditemukan.")
            with open(os.path.join(DIR_KEYS, pejabat["file_publik"]), "rb") as fp:
                pub_pem = fp.read()
        else:
            raise ValueError("Pilih pejabat penandatangan atau unggah file _public.pem.")

        hasil = verifikasi_dokumen_tersemat(berkas_file.read(), pub_pem)
        return jsonify(asdict(hasil))
    except Exception as exc:
        return jsonify({"valid": False, "status": "TIDAK_VALID", "error": str(exc), "alasan": str(exc)}), 400


@app.post("/api/keys")
def api_tambah_kunci_pejabat() -> tuple[Response, int] | Response:
    try:
        nama = request.form.get("nama", "").strip()
        jabatan = request.form.get("jabatan", "").strip()
        password = request.form.get("password", "")
        konfirmasi = request.form.get("konfirmasi", "")
        if not nama or not jabatan:
            raise ValueError("Nama lengkap dan jabatan wajib diisi.")
        if password != konfirmasi:
            raise ValueError("Password dan ulangi password tidak sama.")

        kunci = buat_pasangan_kunci_bytes(f"{jabatan}_{nama}", password)
        pejabat_id = f"{buat_slug(jabatan)}_{uuid.uuid4().hex[:5]}"
        priv_file = f"{pejabat_id}_private.pem"
        pub_file = f"{pejabat_id}_public.pem"

        with open(os.path.join(DIR_KEYS, priv_file), "wb") as fp:
            fp.write(kunci["privat_pem"])
        with open(os.path.join(DIR_KEYS, pub_file), "wb") as fp:
            fp.write(kunci["publik_pem"])

        pejabat_baru = {
            "id": pejabat_id,
            "nama": nama,
            "jabatan": jabatan,
            "id_kunci": kunci["id_kunci"],
            "file_privat": priv_file,
            "file_publik": pub_file,
            "password_hint": "(password pribadi)",
        }
        with DB_LOCK:
            db = _baca_db_unsafe()
            db["pejabat"].append(pejabat_baru)
            _simpan_db_unsafe(db)

        return jsonify({"ok": True, "pejabat": pejabat_baru})
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@app.get("/api/keys/<pejabat_id>/public")
def api_download_public_key(pejabat_id: str):
    try:
        pejabat_id = _validasi_id(pejabat_id)
        with DB_LOCK:
            db = _baca_db_unsafe()
            pejabat = next((p for p in db["pejabat"] if p["id"] == pejabat_id), None)
        if not pejabat:
            return jsonify({"error": "Pejabat tidak ditemukan."}), 404
        with open(os.path.join(DIR_KEYS, pejabat["file_publik"]), "rb") as fp:
            pub_bytes = fp.read()
        return send_file(
            io.BytesIO(pub_bytes),
            mimetype="application/x-pem-file",
            as_attachment=True,
            download_name=pejabat["file_publik"],
        )
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400


inisialisasi_portal()

if __name__ == "__main__":
    print("Portal Tanda Tangan Digital Sekolah berjalan di http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=False)
