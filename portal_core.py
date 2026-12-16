"""
Modul Inti Bersama Portal Tanda Tangan Digital Sekolah
=====================================================
Dipakai bersama oleh:
- portal_siswa.py         (port 5001) : Pengajuan & pengambilan berkas ber-QR oleh Siswa/OSIS
- portal_penandatangan.py (port 5002) : Pengesahan & tempel QR oleh Kepala Sekolah / Guru
- portal_verifikasi.py    (port 5003) : Verifikasi keaslian berkas ber-QR oleh siapa pun
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import qrcode
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from flask import Response, send_file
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


def validasi_id(nilai: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_-]+", nilai):
        raise ValueError("ID tidak valid.")
    return nilai


def mime_dari_nama(nama: str) -> str:
    ekst = os.path.splitext(nama)[1].lower()
    if ekst == ".pdf":
        return "application/pdf"
    if ekst == ".png":
        return "image/png"
    if ekst in (".jpg", ".jpeg"):
        return "image/jpeg"
    if ekst == ".webp":
        return "image/webp"
    if ekst == ".txt":
        return "text/plain; charset=utf-8"
    return "application/octet-stream"


def kirim_file_memori(path: str, mimetype: str, as_attachment: bool, download_name: str) -> Response:
    with open(path, "rb") as fp:
        data = fp.read()
    return send_file(
        io.BytesIO(data),
        mimetype=mimetype,
        as_attachment=as_attachment,
        download_name=download_name,
    )


def hitung_sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def id_kunci_publik(public_key: rsa.RSAPublicKey) -> str:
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
    _, ph = A4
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
    format_output: str = "PNG",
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
    if format_output == "JPEG":
        base.convert("RGB").save(out_buf, format="JPEG", quality=95)
    elif format_output == "WEBP":
        base.convert("RGB").save(out_buf, format="WEBP", quality=95)
    else:
        base.convert("RGB").save(out_buf, format="PNG")
    return out_buf.getvalue()


def sisipkan_tanda_tangan(dokumen_ber_qr: bytes, meta: dict[str, Any]) -> bytes:
    payload_json = json.dumps(meta, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    payload_b64 = base64.b64encode(payload_json)
    return dokumen_ber_qr + MARKER_BEGIN + payload_b64 + MARKER_END


def ekstrak_tanda_tangan(file_bytes: bytes) -> tuple[bytes, dict[str, Any]]:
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
        fmt_map = {
            ".png": ("PNG", "image/png"),
            ".jpg": ("JPEG", "image/jpeg"),
            ".jpeg": ("JPEG", "image/jpeg"),
            ".webp": ("WEBP", "image/webp"),
        }
        fmt_pil, mime_output = fmt_map[ekst]
        dokumen_ber_qr = _tempel_qr_ke_gambar(
            data_berkas,
            qr_pil,
            penandatangan.strip(),
            jabatan.strip(),
            waktu_sah,
            posisi=posisi_qr,
            format_output=fmt_pil,
        )
        nama_output = f"{dasar}_disahkan{ekst}"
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

    berkas_final = sisipkan_tanda_tangan(dokumen_ber_qr, meta)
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
        dokumen_ber_qr, meta = ekstrak_tanda_tangan(file_bytes)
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
# PENYIMPANAN PORTAL BERSAMA
# ==============================================================================
def inisialisasi_portal() -> None:
    os.makedirs(DIR_AJUAN, exist_ok=True)
    os.makedirs(DIR_DISAHKAN, exist_ok=True)
    os.makedirs(DIR_KEYS, exist_ok=True)

    with DB_LOCK:
        if not os.path.isfile(FILE_DB):
            with open(FILE_DB, "w", encoding="utf-8") as f:
                json.dump({"pengajuan": [], "pejabat": []}, f, indent=2, ensure_ascii=False)

        db = baca_db_unsafe()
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
            simpan_db_unsafe(db)


def baca_db_unsafe() -> dict[str, Any]:
    with open(FILE_DB, "r", encoding="utf-8") as f:
        return json.load(f)


def simpan_db_unsafe(db: dict[str, Any]) -> None:
    with open(FILE_DB, "w", encoding="utf-8") as f:
        json.dump(db, f, indent=2, ensure_ascii=False)


def ringkasan_pejabat_publik(pejabat: dict[str, Any]) -> dict[str, Any]:
    """Mengembalikan info pejabat tanpa field sensitif (tanpa file_privat / password_hint)."""
    return {
        "id": pejabat["id"],
        "nama": pejabat["nama"],
        "jabatan": pejabat["jabatan"],
        "id_kunci": pejabat["id_kunci"],
        "file_publik": pejabat["file_publik"],
    }


# ==============================================================================
# GAYA CSS & MODAL BERSAMA UNTUK 3 APLIKASI TERPISAH
# ==============================================================================
COMMON_STYLES = r"""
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
    .container { max-width: 960px; margin: 0 auto; }
    header h1 { margin: 0; font-size: 1.35rem; font-weight: 700; }
    header p { margin: 5px 0 0; font-size: 0.9rem; color: #cbd5e1; }
    .nav-links {
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
      margin-top: 12px;
    }
    .nav-pill {
      display: inline-block;
      padding: 5px 12px;
      border-radius: 999px;
      font-size: 0.8rem;
      font-weight: 600;
      text-decoration: none;
      background: rgba(255, 255, 255, 0.14);
      color: #e2e8f0;
      border: 1px solid rgba(255, 255, 255, 0.2);
    }
    .nav-pill.current {
      background: #ffffff;
      color: var(--navy);
    }
    main { padding: 20px 16px 48px; }
    .card {
      background: var(--surface);
      border: 1px solid #e2e8f0;
      border-radius: 14px;
      padding: 22px;
      box-shadow: 0 4px 16px rgba(15, 23, 42, 0.05);
    }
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
"""

COMMON_JS = r"""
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
        throw new Error('Tidak dapat terhubung ke server Python. Pastikan script portal masih berjalan di terminal.');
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
"""
