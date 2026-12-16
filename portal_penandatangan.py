#!/usr/bin/env python3
"""
Portal Kepala Sekolah / Guru Penanggung Jawab (http://127.0.0.1:5002)
=====================================================================
Khusus POV Penandatangan (Kepala Sekolah / Guru):
- Melihat pengajuan berkas masuk dari Siswa / OSIS
- Menandatangani berkas & menempelkan QR Code langsung ke berkas menggunakan Kunci Privat
- Menambah/mendaftarkan pasangan kunci RSA-3072 pejabat sekolah baru
"""

from __future__ import annotations

import os
import uuid

from flask import Flask, Response, jsonify, render_template_string, request

import portal_core as core

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = core.MAX_UPLOAD_MB * 1024 * 1024

HTML_PENANDATANGAN = f"""<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Portal Kepsek / Guru — Pengesahan &amp; Tanda Tangan Berkas</title>
  <style>{core.COMMON_STYLES}</style>
</head>
<body>
  <header>
    <div class="container">
      <h1>Portal Kepala Sekolah / Guru — Penandatanganan Berkas</h1>
      <p>Periksa ajuan dari Siswa/OSIS lalu sahkan berkas dengan menempelkan QR Code &amp; tanda tangan RSA-3072.</p>
      <div class="nav-links">
        <a class="nav-pill" href="http://127.0.0.1:5001">1. Portal Siswa / OSIS (:5001)</a>
        <a class="nav-pill current" href="http://127.0.0.1:5002">2. Portal Kepsek / Guru (:5002)</a>
        <a class="nav-pill" href="http://127.0.0.1:5003">3. Portal Verifikasi (:5003)</a>
      </div>
    </div>
  </header>

  <main class="container">
    <section class="card">
      <span class="pov-badge pov-kepsek">POV: Kepala Sekolah / Guru Penanggung Jawab</span>
      <h2>Daftar Pengajuan Masuk &amp; Aksi Penandatanganan</h2>
      <p class="desc">Klik <strong>Tandatangani &amp; Tempel QR</strong> pada berkas ajuan siswa. Setelah selesai, hasil berkas ber-QR otomatis muncul di Portal Siswa/OSIS.</p>

      <div class="info-demo" id="info-kunci-demo">Memuat daftar kunci pejabat...</div>
      <div style="margin-bottom:12px;">
        <button type="button" class="btn-sm" onclick="muatData()">Refresh Pengajuan Masuk</button>
      </div>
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
    let activeSignId = null;

    async function muatData() {{
      try {{
        const {{ resp, data }} = await fetchJson('/api/state');
        if (!resp.ok) return;
        state = data;
        document.getElementById('info-kunci-demo').innerHTML =
          '<div><strong>Kunci Pejabat Sekolah Terdaftar:</strong></div>' +
          state.pejabat.map(p =>
            `<strong>${{esc(p.jabatan)}}</strong> (${{esc(p.nama)}}) — Password: <code>${{esc(p.password_hint || 'sesuai yang dibuat')}}</code> | <a href="/api/keys/${{esc(p.id)}}/private" download>Download Private Key</a> · <a href="/api/keys/${{esc(p.id)}}/public" download>Public Key</a>`
          ).join('<br/>');
        renderList();
      }} catch (e) {{
        console.error(e);
      }}
    }}

    function renderList() {{
      const box = document.getElementById('list-kepsek');
      if (!state.pengajuan.length) {{
        box.innerHTML = '<div class="item-box">Belum ada pengajuan masuk dari siswa/OSIS.</div>';
        return;
      }}
      box.innerHTML = state.pengajuan.map(item => {{
        const sudah = item.status === 'SUDAH_DISAHKAN';
        const badge = sudah
          ? '<span class="status-pill st-done">SUDAH DISAHKAN</span>'
          : '<span class="status-pill st-wait">MENUNGGU TANDA TANGAN</span>';

        const opsiPejabat = state.pejabat.map(p =>
          `<option value="${{esc(p.id)}}" ${{p.id === item.tujuan_pejabat_id ? 'selected' : ''}}>${{esc(p.jabatan)}} — ${{esc(p.nama)}}</option>`
        ).join('');

        const formSign = (!sudah && activeSignId === item.id)
          ? `
            <form class="sign-panel" onsubmit="prosesTandatangan(event, '${{esc(item.id)}}')">
              <strong>Konfirmasi Penandatanganan &amp; Tempel QR Code</strong>
              <div class="grid-2" style="margin-top:10px;">
                <div class="field">
                  <label>Penandatangan (Kunci Tersimpan)</label>
                  <select name="pejabat_id">${{opsiPejabat}}</select>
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
                  <label>Upload Kunci Privat Manual (.pem) — Opsional</label>
                  <input type="file" name="kunci_privat" accept=".pem" />
                </div>
              </div>
              <div class="item-actions">
                <button type="submit" class="btn-sm ok">Sahkan &amp; Kirim Berkas Ber-QR ke Siswa</button>
                <button type="button" class="btn-sm" onclick="activeSignId=null; renderList()">Batal</button>
              </div>
              <div id="sign-err-${{esc(item.id)}}" class="result-box"></div>
            </form>
          `
          : '';

        return `
          <div class="item-box">
            <div class="item-head">
              <div>
                <strong>${{esc(item.nama_kegiatan)}}</strong> (${{esc(item.organisasi)}})<br/>
                <span class="item-meta">Pengaju: ${{esc(item.pengaju)}} | Berkas: ${{esc(item.nama_file_asli)}} | Tujuan: ${{esc(item.tujuan_label)}}</span>
              </div>
              ${{badge}}
            </div>
            <div class="item-actions">
              <button type="button" class="btn-sm" onclick="bukaPreview('/api/pengajuan/${{esc(item.id)}}/preview/asli', 'Berkas Asli dari Siswa', '${{esc(item.nama_file_asli)}}')">Lihat Berkas Asli</button>
              ${{!sudah
                ? `<button type="button" class="btn-sm primary" onclick="activeSignId='${{esc(item.id)}}'; renderList()">Tandatangani &amp; Tempel QR</button>`
                : `<button type="button" class="btn-sm dark" onclick="bukaPreview('/api/pengajuan/${{esc(item.id)}}/preview/disahkan', 'Hasil Berkas Ber-QR', '${{esc(item.nama_file_disahkan)}}')">Lihat Hasil Ber-QR</button>`}}
            </div>
            ${{formSign}}
          </div>
        `;
      }}).join('');
    }}

    async function prosesTandatangan(e, ajuanId) {{
      e.preventDefault();
      const form = e.target;
      const errBox = document.getElementById('sign-err-' + ajuanId);
      const submitBtn = form.querySelector('button[type="submit"]');
      submitBtn.disabled = true;
      submitBtn.textContent = 'Menempelkan QR & menandatangani...';
      try {{
        const fd = new FormData(form);
        const {{ resp, data }} = await fetchJson(`/api/pengajuan/${{ajuanId}}/sign`, {{ method: 'POST', body: fd }});
        if (!resp.ok || !data.ok) throw new Error(data.error || 'Gagal menandatangani berkas.');
        activeSignId = null;
        await muatData();
      }} catch (err) {{
        errBox.className = 'result-box err';
        errBox.innerHTML = `<div class="result-title">GAGAL MENANDATANGANI</div><div>${{esc(err.message)}}</div>`;
      }} finally {{
        submitBtn.disabled = false;
        submitBtn.textContent = 'Sahkan & Kirim Berkas Ber-QR ke Siswa';
      }}
    }}

    document.getElementById('form-keygen').addEventListener('submit', async (e) => {{
      e.preventDefault();
      const btn = document.getElementById('btn-keygen');
      const box = document.getElementById('res-keygen');
      if (document.getElementById('kg-pw1').value !== document.getElementById('kg-pw2').value) {{
        box.className = 'result-box err';
        box.innerHTML = '<div class="result-title">PASSWORD TIDAK COCOK</div><div>Password dan ulangi password harus sama.</div>';
        return;
      }}
      btn.disabled = true;
      btn.textContent = 'Membuat kunci RSA-3072...';
      try {{
        const fd = new FormData(e.target);
        const {{ resp, data }} = await fetchJson('/api/keys', {{ method: 'POST', body: fd }});
        if (!resp.ok || !data.ok) throw new Error(data.error || 'Gagal membuat kunci.');
        box.className = 'result-box ok';
        box.innerHTML = `<div class="result-title">KUNCI PEJABAT BARU BERHASIL DIDAFTARKAN</div><div>ID Kunci Publik: <code>${{esc(data.pejabat.id_kunci)}}</code></div>`;
        e.target.reset();
        await muatData();
      }} catch (err) {{
        box.className = 'result-box err';
        box.innerHTML = `<div class="result-title">GAGAL MEMBUAT KUNCI</div><div>${{esc(err.message)}}</div>`;
      }} finally {{
        btn.disabled = false;
        btn.textContent = 'Buat & Daftarkan Kunci Pejabat Baru';
      }}
    }});

    muatData();
  </script>
</body>
</html>
"""


@app.get("/")
def index() -> str:
    return render_template_string(HTML_PENANDATANGAN)


@app.get("/api/state")
def api_state() -> Response:
    with core.DB_LOCK:
        db = core.baca_db_unsafe()
    return jsonify(
        {
            "pengajuan": list(reversed(db.get("pengajuan", []))),
            "pejabat": db.get("pejabat", []),
        }
    )


@app.post("/api/pengajuan/<ajuan_id>/sign")
def api_tandatangani_pengajuan(ajuan_id: str) -> tuple[Response, int] | Response:
    try:
        ajuan_id = core.validasi_id(ajuan_id)
        password = request.form.get("password", "")
        posisi_qr = request.form.get("posisi_qr", "kanan_bawah")
        pejabat_id = request.form.get("pejabat_id", "").strip()
        kunci_upload = request.files.get("kunci_privat")

        with core.DB_LOCK:
            db = core.baca_db_unsafe()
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
            with open(os.path.join(core.DIR_KEYS, pejabat["file_privat"]), "rb") as fk:
                kunci_privat_pem = fk.read()
            penandatangan = pejabat["nama"]
            jabatan = pejabat["jabatan"]

        with open(os.path.join(core.DIR_AJUAN, item["file_asli_disk"]), "rb") as fa:
            data_asli = fa.read()

        res = core.tandatangani_dokumen_dengan_qr(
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
        with open(os.path.join(core.DIR_DISAHKAN, file_disahkan_disk), "wb") as fo:
            fo.write(res["file_bytes"])

        with core.DB_LOCK:
            db = core.baca_db_unsafe()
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
            core.simpan_db_unsafe(db)

        return jsonify({"ok": True, "item": target, "metadata": res["metadata"]})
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

        kunci = core.buat_pasangan_kunci_bytes(f"{jabatan}_{nama}", password)
        pejabat_id = f"{core.buat_slug(jabatan)}_{uuid.uuid4().hex[:5]}"
        priv_file = f"{pejabat_id}_private.pem"
        pub_file = f"{pejabat_id}_public.pem"

        with open(os.path.join(core.DIR_KEYS, priv_file), "wb") as fp:
            fp.write(kunci["privat_pem"])
        with open(os.path.join(core.DIR_KEYS, pub_file), "wb") as fp:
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
        with core.DB_LOCK:
            db = core.baca_db_unsafe()
            db["pejabat"].append(pejabat_baru)
            core.simpan_db_unsafe(db)

        return jsonify({"ok": True, "pejabat": core.ringkasan_pejabat_publik(pejabat_baru)})
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@app.get("/api/keys/<pejabat_id>/<jenis>")
def api_download_key_pejabat(pejabat_id: str, jenis: str):
    try:
        pejabat_id = core.validasi_id(pejabat_id)
        if jenis not in ("private", "public"):
            return jsonify({"error": "Jenis kunci tidak valid."}), 400
        with core.DB_LOCK:
            db = core.baca_db_unsafe()
            pejabat = next((p for p in db["pejabat"] if p["id"] == pejabat_id), None)
        if not pejabat:
            return jsonify({"error": "Pejabat tidak ditemukan."}), 404
        nama_file = pejabat["file_privat"] if jenis == "private" else pejabat["file_publik"]
        return core.kirim_file_memori(
            os.path.join(core.DIR_KEYS, nama_file),
            mimetype="application/x-pem-file",
            as_attachment=True,
            download_name=nama_file,
        )
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400


core.inisialisasi_portal()

if __name__ == "__main__":
    print("Portal Kepala Sekolah / Guru berjalan di http://127.0.0.1:5002")
    app.run(host="127.0.0.1", port=5002, debug=False)
