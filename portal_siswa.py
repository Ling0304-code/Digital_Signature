#!/usr/bin/env python3
"""
Portal Siswa / OSIS (http://127.0.0.1:5001)
==========================================
Khusus POV Siswa / Organisasi Siswa:
- Mengajukan berkas proposal/surat acara untuk disahkan Kepsek/Guru
- Melihat status pengajuan (Menunggu Pengesahan / Sudah Disahkan)
- Mengunduh dan mem-preview berkas ber-QR hasil pengesahan
"""

from __future__ import annotations

import os
import uuid
from datetime import datetime

from flask import Flask, Response, jsonify, render_template_string, request

import portal_core as core

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = core.MAX_UPLOAD_MB * 1024 * 1024

HTML_SISWA = f"""<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Portal Siswa / OSIS — Pengajuan Pengesahan Berkas</title>
  <style>{core.COMMON_STYLES}</style>
</head>
<body>
  <header>
    <div class="container">
      <h1>Portal Siswa / OSIS — Pengajuan &amp; Pengambilan Berkas Ber-QR</h1>
      <p>Ajukan proposal acara ke Kepala Sekolah / Guru, lalu unduh berkas ber-QR setelah disahkan.</p>
      <div class="nav-links">
        <a class="nav-pill current" href="http://127.0.0.1:5001">1. Portal Siswa / OSIS (:5001)</a>
        <a class="nav-pill" href="http://127.0.0.1:5002">2. Portal Kepsek / Guru (:5002)</a>
        <a class="nav-pill" href="http://127.0.0.1:5003">3. Portal Verifikasi (:5003)</a>
      </div>
    </div>
  </header>

  <main class="container">
    <section class="card">
      <span class="pov-badge pov-siswa">POV: Siswa / Organisasi (OSIS)</span>
      <h2>Ajukan Berkas Kegiatan untuk Pengesahan</h2>
      <p class="desc">Unggah proposal/surat acara (<strong>PDF</strong>, <strong>PNG/JPG</strong>, atau <strong>TXT</strong>). Setelah ditandatangani di Portal Kepsek/Guru, file ber-QR otomatis muncul di daftar bawah untuk Anda unduh.</p>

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
        <button type="button" class="btn-sm" onclick="muatData()">Refresh Daftar</button>
      </div>
      <div id="list-siswa" class="item-list"></div>
    </section>
  </main>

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
    {core.COMMON_JS}
    let state = {{ pengajuan: [], pejabat: [] }};

    async function muatData() {{
      try {{
        const {{ resp, data }} = await fetchJson('/api/state');
        if (!resp.ok) return;
        state = data;
        const sel = document.getElementById('aj-tujuan');
        const prev = sel.value;
        sel.innerHTML = state.pejabat.map(p =>
          `<option value="${{esc(p.id)}}">${{esc(p.jabatan)}} — ${{esc(p.nama)}}</option>`
        ).join('');
        if (prev) sel.value = prev;
        renderList();
      }} catch (e) {{
        console.error(e);
      }}
    }}

    function renderList() {{
      const box = document.getElementById('list-siswa');
      if (!state.pengajuan.length) {{
        box.innerHTML = '<div class="item-box">Belum ada berkas yang diajukan.</div>';
        return;
      }}
      box.innerHTML = state.pengajuan.map(item => {{
        const sudah = item.status === 'SUDAH_DISAHKAN';
        const badge = sudah
          ? '<span class="status-pill st-done">SUDAH DISAHKAN (QR TERLAMPIR)</span>'
          : '<span class="status-pill st-wait">MENUNGGU PENGESAHAN</span>';

        const aksi = sudah
          ? `
            <a class="btn-sm ok" href="/api/pengajuan/${{esc(item.id)}}/download/disahkan" download>Download Berkas Ber-QR (${{esc(item.nama_file_disahkan)}})</a>
            <button type="button" class="btn-sm dark" onclick="bukaPreview('/api/pengajuan/${{esc(item.id)}}/preview/disahkan', 'Preview Berkas Disahkan (Ber-QR)', '${{esc(item.nama_file_disahkan)}}')">Lihat QR di Berkas</button>
            <a class="btn-sm" href="/api/keys/${{esc(item.pejabat_penandatangan_id)}}/public" download>Download Public Key</a>
            <a class="btn-sm primary" href="http://127.0.0.1:5003" target="_blank">Buka Portal Verifikasi</a>
          `
          : `<a class="btn-sm" href="/api/pengajuan/${{esc(item.id)}}/download/asli" download>Lihat Berkas Diajukan (${{esc(item.nama_file_asli)}})</a>`;

        return `
          <div class="item-box">
            <div class="item-head">
              <div>
                <strong>${{esc(item.nama_kegiatan)}}</strong> (${{esc(item.organisasi)}})<br/>
                <span class="item-meta">Pengaju: ${{esc(item.pengaju)}} | Tujuan: ${{esc(item.tujuan_label)}} | Diajukan: ${{esc(item.waktu_ajuan)}}</span>
                ${{sudah ? `<div class="item-meta">Disahkan oleh: <strong>${{esc(item.penandatangan)}} (${{esc(item.jabatan)}})</strong> pada ${{esc(item.waktu_sah)}}</div>` : ''}}
              </div>
              ${{badge}}
            </div>
            <div class="item-actions">${{aksi}}</div>
          </div>
        `;
      }}).join('');
    }}

    document.getElementById('form-ajukan').addEventListener('submit', async (e) => {{
      e.preventDefault();
      const btn = document.getElementById('btn-ajukan');
      const box = document.getElementById('res-ajukan');
      btn.disabled = true;
      btn.textContent = 'Mengirim pengajuan...';
      try {{
        const fd = new FormData(e.target);
        const {{ resp, data }} = await fetchJson('/api/pengajuan', {{ method: 'POST', body: fd }});
        if (!resp.ok || !data.ok) throw new Error(data.error || 'Gagal mengirim pengajuan.');
        box.className = 'result-box ok';
        box.innerHTML = `<div class="result-title">PENGAJUAN BERHASIL DIKIRIM</div><div>Berkas masuk ke antrean <strong>${{esc(data.item.tujuan_label)}}</strong> (Portal :5002) untuk ditandatangani.</div>`;
        e.target.reset();
        await muatData();
      }} catch (err) {{
        box.className = 'result-box err';
        box.innerHTML = `<div class="result-title">GAGAL MENGAJUKAN</div><div>${{esc(err.message)}}</div>`;
      }} finally {{
        btn.disabled = false;
        btn.textContent = 'Kirim Pengajuan Pengesahan';
      }}
    }});

    muatData();
  </script>
</body>
</html>
"""


@app.get("/")
def index() -> str:
    return render_template_string(HTML_SISWA)


@app.get("/api/state")
def api_state() -> Response:
    with core.DB_LOCK:
        db = core.baca_db_unsafe()
    return jsonify(
        {
            "pengajuan": list(reversed(db.get("pengajuan", []))),
            "pejabat": [core.ringkasan_pejabat_publik(p) for p in db.get("pejabat", [])],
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
        tujuan_id = core.validasi_id(request.form.get("tujuan_pejabat_id", "").strip())
        if not pengaju or not nama_kegiatan:
            raise ValueError("Nama pengaju dan nama kegiatan wajib diisi.")

        data_bytes = berkas.read()
        if not data_bytes:
            raise ValueError("Berkas yang diunggah kosong.")

        ajuan_id = f"AJU-{datetime.now(core.WIB).strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6]}"
        file_asli_disk = f"{ajuan_id}_{core.buat_slug(os.path.splitext(nama_asli)[0])}{ekst}"
        with open(os.path.join(core.DIR_AJUAN, file_asli_disk), "wb") as f:
            f.write(data_bytes)

        with core.DB_LOCK:
            db = core.baca_db_unsafe()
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
                "waktu_ajuan": datetime.now(core.WIB).strftime("%Y-%m-%d %H:%M WIB"),
                "status": "MENUNGGU_PENGESAHAN",
                "nama_file_disahkan": None,
                "file_disahkan_disk": None,
                "penandatangan": None,
                "jabatan": None,
                "pejabat_penandatangan_id": None,
                "waktu_sah": None,
            }
            db["pengajuan"].append(item)
            core.simpan_db_unsafe(db)

        return jsonify({"ok": True, "item": item})
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@app.get("/api/pengajuan/<ajuan_id>/<mode>/<jenis>")
def api_ambil_berkas(ajuan_id: str, mode: str, jenis: str):
    try:
        ajuan_id = core.validasi_id(ajuan_id)
        with core.DB_LOCK:
            db = core.baca_db_unsafe()
            item = next((x for x in db["pengajuan"] if x["id"] == ajuan_id), None)
        if not item:
            return jsonify({"error": "Pengajuan tidak ditemukan."}), 404

        if jenis == "asli":
            path = os.path.join(core.DIR_AJUAN, item["file_asli_disk"])
            nama_dl = item["nama_file_asli"]
        elif jenis == "disahkan" and item.get("file_disahkan_disk"):
            path = os.path.join(core.DIR_DISAHKAN, item["file_disahkan_disk"])
            nama_dl = item["nama_file_disahkan"]
        else:
            return jsonify({"error": "Berkas belum tersedia."}), 404

        return core.kirim_file_memori(
            path,
            mimetype=core.mime_dari_nama(nama_dl),
            as_attachment=(mode == "download"),
            download_name=nama_dl,
        )
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400


@app.get("/api/keys/<pejabat_id>/public")
def api_download_public_key(pejabat_id: str):
    try:
        pejabat_id = core.validasi_id(pejabat_id)
        with core.DB_LOCK:
            db = core.baca_db_unsafe()
            pejabat = next((p for p in db["pejabat"] if p["id"] == pejabat_id), None)
        if not pejabat:
            return jsonify({"error": "Pejabat tidak ditemukan."}), 404
        return core.kirim_file_memori(
            os.path.join(core.DIR_KEYS, pejabat["file_publik"]),
            mimetype="application/x-pem-file",
            as_attachment=True,
            download_name=pejabat["file_publik"],
        )
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400


core.inisialisasi_portal()

if __name__ == "__main__":
    print("Portal Siswa / OSIS berjalan di http://127.0.0.1:5001")
    app.run(host="127.0.0.1", port=5001, debug=False)
