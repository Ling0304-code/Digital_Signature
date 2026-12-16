#!/usr/bin/env python3
"""
Antarmuka GUI Desktop (Tkinter)
Sistem Tanda Tangan Digital - Pengesahan Berkas Kegiatan Sekolah
"""

from __future__ import annotations

import os
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from crypto_engine import (
    EKSTENSI_TTD,
    buat_pasangan_kunci,
    tandatangani_berkas,
    verifikasi_berkas,
)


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

    # ------------------------------------------------------------------
    # Helper baris input file
    # ------------------------------------------------------------------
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

    # ------------------------------------------------------------------
    # TAB 1: TANDATANGANI BERKAS
    # ------------------------------------------------------------------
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

    def _tulis_log(self, widget: tk.Text, teks: str) -> None:
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", teks)
        widget.configure(state="disabled")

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

    # ------------------------------------------------------------------
    # TAB 2: VERIFIKASI BERKAS
    # ------------------------------------------------------------------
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

    # ------------------------------------------------------------------
    # TAB 3: BUAT PASANGAN KUNCI
    # ------------------------------------------------------------------
    def _bangun_tab_key(self, parent: ttk.Frame) -> None:
        parent.columnconfigure(1, weight=1)

        ttk.Label(
            parent,
            text="Membuat pasangan kunci RSA-3072 baru untuk pejabat sekolah (Kepala Sekolah / Guru Pembina).",
            foreground="#334155",
            wraplength=680,
        ).grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 10))

        self.key_nama = tk.StringVar(value="Kepala Sekolah")
        self.key_folder = tk.StringVar(value=os.path.abspath("keys"))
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
                folder_output=self.key_folder.get().strip() or "keys",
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


def main() -> None:
    app = AplikasiTandaTanganDigital()
    app.mainloop()


if __name__ == "__main__":
    main()
