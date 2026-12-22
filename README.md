# access-control-lab-v2

Lab latihan **access control** untuk belajar bug bounty. Lab ini berjalan **hanya di komputer Anda** (127.0.0.1), memakai **data 100% sintetis**, dan **tidak melakukan panggilan jaringan keluar**.

Ada 8 lab interaktif. Setiap lab punya objek seed dengan ID, panel request (method, path, status, response), dan toggle mode **Rentan** / **Aman (fixed)**. Di mode Rentan serangan berhasil. Di mode Aman serangan yang sama ditolak (403/404 atau hasil terfilter), sementara akses sah pemilik tetap berjalan.

![Tangkapan layar access-control-lab-v2: Lab 1 IDOR berhasil dieksploitasi di mode Rentan](docs/screenshot.png)

## Fitur

- 8 lab yang terhubung ke logika otorisasi sungguhan di backend, bukan teks statis.
- Akun sintetis: **Alice** (pemilik), **Bob** (penyerang/user lain), dan **Guest**, dengan pengganti akun di header.
- **Mode global** Rentan/Aman yang berlaku untuk semua lab. Mode aktif ditampilkan di banner berwarna dan dikirim di setiap request sebagai header `X-Lab-Mode`.
- Panel request yang bisa diedit (method, path, body JSON), langkah cepat per lab, dan riwayat request.
- Response menampilkan status HTTP, body, dan klasifikasi hasil: *serangan berhasil*, *serangan terblokir*, *akses sah*, atau *ditolak*.
- **Skor**: +50 per lab saat eksploit berhasil di mode Rentan, +50 saat serangan terbukti terblokir di mode Aman. Total 800 poin.
- Progres disimpan di `localStorage` browser saja. Tersedia tombol reset data per lab, reset data server, dan reset semua progres.
- Penjelasan, petunjuk, solusi, dan remediasi dalam Bahasa Indonesia.
- UI responsif dan aksesibel: label form, `aria-live` untuk response, *skip link*, fokus terlihat, tanpa framework.
- Nol dependensi: hanya pustaka standar Python 3.

## Daftar lab

| # | Lab | Akun | Endpoint utama | Rentan | Aman (fixed) |
|---|-----|------|----------------|--------|--------------|
| 1 | IDOR dokumen profil | Bob | `GET /api/lab1/documents/101` | 200, dokumen Alice bocor | 404 |
| 2 | BOLA invoice | Bob | `GET /api/lab2/invoices/5001` | 200, invoice Alice bocor | 403 |
| 3 | Downgrade izin berbagi (editor → viewer) | Alice lalu Bob | `PUT /api/lab3/docs/301` | 200, viewer masih bisa edit | 403 |
| 4 | Revokasi anggota | Alice lalu Bob | `GET /api/lab4/workspaces/401/files` | 200, anggota yang dihapus masih masuk | 403 |
| 5 | Eskalasi akses guest | Guest | `PATCH /api/lab5/projects/501/members/guest` | 200, guest menjadi admin | 403 |
| 6 | Undangan kedaluwarsa/dipakai ulang | Bob | `POST /api/lab6/invites/accept` | 200, token lama diterima | 403 |
| 7 | Otorisasi export/download | Bob | `GET /api/lab7/exports/exp-701.csv` | 200, CSV gaji Alice | 404 |
| 8 | Kebocoran search/list | Bob | `GET /api/lab8/search?q=gaji` | Catatan pribadi Alice ikut muncul | Hasil terfilter |

Langkah lengkap per lab ada di [MANUAL.md](MANUAL.md).

## Mulai cepat

Butuh Python 3.9 atau lebih baru. Tidak perlu `pip install`.

```bash
git clone https://github.com/afahru/access-control-lab-v2.git
cd access-control-lab-v2
python3 server.py
```

Buka `http://127.0.0.1:8765/` di browser. Untuk port lain: `python3 server.py --port 9000` atau `LAB_PORT=9000 python3 server.py`.

## Menjalankan test

```bash
python3 -m unittest discover -s tests -v
```

Test suite (35 test, stdlib `unittest`) memeriksa, untuk **setiap** lab:

1. eksploit berhasil di mode Rentan,
2. percobaan yang sama ditolak di mode Aman,
3. akses sah (pemilik/user yang berhak) tetap berhasil.

Test juga memeriksa bahwa server hanya bind ke `127.0.0.1` dan menolak alamat non-loopback, header `Host` asing ditolak (proteksi DNS rebinding), path traversal diblokir, header CSP terpasang, serta tidak ada URL eksternal, CDN, atau analytics di kode aplikasi.

## Cara kerja singkat

- Akun dipilih lewat header `X-Lab-User: alice|bob|guest`. Ini sengaja disederhanakan untuk lab, jadi tidak ada password atau token sungguhan.
- Mode dipilih lewat header `X-Lab-Mode: vulnerable|fixed`. Bila header tidak ada, default-nya `fixed`.
- Setiap handler menghitung keputusan kebijakan rentan dan kebijakan aman. Server mengirim header `X-Lab-Event` (`exploit`, `blocked`, `legit`, `denied`) yang dipakai UI untuk skor.
- Data disimpan di memori dan kembali ke seed awal saat server di-restart atau lewat `POST /api/reset`.

## Struktur

```
server.py          # server HTTP stdlib + logika otorisasi 8 lab
static/            # index.html, app.js, style.css (tanpa CDN)
tests/test_labs.py # test otomatis
docs/screenshot.png
MANUAL.md          # panduan langkah demi langkah
```

## Keamanan & disclaimer

- **Hanya untuk latihan lokal.** Server menolak bind ke alamat selain loopback dan menolak request dengan header `Host` selain `127.0.0.1`/`localhost`.
- **Semua data fiktif**: nama, NIK, alamat, gaji, dan `FLAG{...}` hanyalah contoh. Tidak ada kredensial asli.
- **Tanpa panggilan keluar**: tidak ada telemetri, CDN, font eksternal, atau analytics. CSP `default-src 'self'` diterapkan.
- Kode di mode Rentan **sengaja cacat**. Jangan menyalinnya ke aplikasi produksi.
- Gunakan teknik yang dipelajari hanya pada target yang Anda miliki atau yang secara eksplisit masuk scope program bug bounty.

## Lisensi

[MIT](LICENSE)
