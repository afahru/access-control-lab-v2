# Manual access-control-lab-v2

Panduan langkah demi langkah untuk 8 lab. Semua data sintetis dan berjalan lokal di `http://127.0.0.1:8765/`.

## Persiapan umum

1. Jalankan `python3 server.py`, lalu buka `http://127.0.0.1:8765/`.
2. Di header ada tiga kontrol:
   - **Mode global**: *Rentan* atau *Aman (fixed)*. Mode berlaku untuk semua lab dan ditunjukkan oleh banner merah (Rentan) atau hijau (Aman).
   - **Akun aktif**: Alice (pemilik), Bob (penyerang), atau Guest.
   - **Skor**: maksimal 800 (100 per lab).
3. Pilih lab di menu kiri. Klik **Langkah cepat** untuk mengisi panel request (akun ikut diganti), lalu klik **Kirim**. Anda juga bisa mengedit method, path, dan body secara manual.
4. Hasil request tampil di bawah panel: method/path, status HTTP, akun, mode, klasifikasi hasil, dan body response.
5. Poin: **+50** saat request menghasilkan *SERANGAN BERHASIL* di mode Rentan, **+50** saat percobaan yang sama menghasilkan *SERANGAN TERBLOKIR* di mode Aman.
6. Tombol reset:
   - **Reset data lab ini**: kembalikan data server lab aktif ke seed awal.
   - **Reset data server**: kembalikan data semua lab ke seed awal.
   - **Reset semua progres**: hapus skor di localStorage dan reset data server.

Alur yang disarankan untuk setiap lab: mode Rentan → jalankan langkah → klik *Reset data lab ini* → mode Aman → jalankan langkah yang sama.

Contoh dengan `curl` (opsional):

```bash
curl -s -H 'X-Lab-User: bob' -H 'X-Lab-Mode: vulnerable' http://127.0.0.1:8765/api/lab1/documents/101
```

---

## Lab 1 · IDOR pada dokumen profil

- **Setup**: data seed. Dokumen 101 milik Alice, dokumen 102 milik Bob.
- **Akun**: Bob (penyerang), Alice (verifikasi akses sah).
- **Langkah**:
  1. Sebagai Bob: `GET /api/lab1/documents/102` → 200 (dokumen sendiri).
  2. Sebagai Bob: `GET /api/lab1/documents/101`.
  3. Sebagai Alice: `GET /api/lab1/documents/101`.
- **Hasil Rentan**: langkah 2 → **200** berisi `FLAG{idor-profil-alice}`.
- **Hasil Aman**: langkah 2 → **404** "Dokumen tidak ditemukan". Langkah 3 tetap 200.
- **Penjelasan**: server mengambil objek berdasarkan ID dari URL dan hanya memeriksa bahwa user sudah login, tanpa memeriksa pemiliknya.
- **Remediasi**: query dengan filter kepemilikan (`WHERE id = ? AND owner_id = ?`). Kembalikan 404 agar keberadaan objek tidak bocor. ID acak (UUID) hanya lapisan tambahan, bukan pengganti otorisasi.

## Lab 2 · BOLA pada objek invoice

- **Setup**: invoice 5001 milik Alice, 5002 milik Bob.
- **Akun**: Bob, Alice.
- **Langkah**:
  1. Sebagai Bob: `GET /api/lab2/invoices/5002` → 200.
  2. Sebagai Bob: `GET /api/lab2/invoices/5001`.
  3. Sebagai Alice: `GET /api/lab2/invoices/5001`.
- **Hasil Rentan**: langkah 2 → **200**, alamat, nominal, dan `FLAG{bola-invoice-alice}` bocor.
- **Hasil Aman**: langkah 2 → **403**. Langkah 3 tetap 200.
- **Penjelasan**: Broken Object Level Authorization (OWASP API1). Endpoint API tidak memvalidasi hubungan user dengan objek.
- **Remediasi**: pengecekan otorisasi objek terpusat (policy/middleware) untuk setiap handler yang menerima ID, ditambah test regresi "user A tidak bisa mengakses objek user B".

## Lab 3 · Downgrade izin berbagi (editor → viewer)

- **Setup**: dokumen 301 milik Alice, dibagikan ke Bob sebagai **editor**.
- **Akun**: Alice (menurunkan izin), Bob (penyerang).
- **Langkah**:
  1. Sebagai Alice: `POST /api/lab3/docs/301/share` body `{"user":"bob","role":"viewer"}` → 200.
  2. Sebagai Bob: `GET /api/lab3/docs/301` → `your_role: "viewer"`.
  3. Sebagai Bob: `PUT /api/lab3/docs/301` body `{"content":"Diubah oleh Bob (viewer)!"}`.
  4. Sebagai Alice: `PUT /api/lab3/docs/301` body `{"content":"Revisi resmi oleh Alice."}`.
- **Hasil Rentan**: langkah 3 → **200**, isi dokumen berubah walaupun Bob hanya viewer.
- **Hasil Aman**: langkah 3 → **403** "Role Anda viewer: tidak boleh mengedit". Langkah 2 (baca) dan 4 (pemilik edit) tetap 200.
- **Penjelasan**: mode rentan hanya memeriksa "Bob ada di daftar share", bukan role-nya. Pola serupa terjadi saat role di-cache di sesi/JWT dan tidak diperbarui setelah diturunkan.
- **Remediasi**: periksa izin spesifik (`can_edit`) dari sumber kebenaran pada setiap operasi tulis, dan invalidasi cache/sesi saat izin berubah.

## Lab 4 · Anggota yang dihapus masih punya akses

- **Setup**: workspace 401 milik Alice dengan anggota Alice dan Bob. Saat bergabung, setiap anggota mendapat *grant* akses.
- **Akun**: Alice (menghapus), Bob (penyerang).
- **Langkah**:
  1. Sebagai Bob: `GET /api/lab4/workspaces/401/files` → 200 (masih anggota, sah).
  2. Sebagai Alice: `DELETE /api/lab4/workspaces/401/members/bob` → 200. Tabel objek menunjukkan Bob sudah tidak tercantum.
  3. Sebagai Bob: `GET /api/lab4/workspaces/401/files`.
  4. Sebagai Alice: `GET /api/lab4/workspaces/401/files`.
- **Hasil Rentan**: langkah 3 → **200** berisi `FLAG{revocation-bob-masih-masuk}`.
- **Hasil Aman**: langkah 3 → **403** "Anda bukan anggota workspace ini". Langkah 4 tetap 200.
- **Penjelasan**: penghapusan anggota hanya mengubah daftar anggota. Grant akses lama tidak dicabut, dan endpoint file mempercayai grant tersebut.
- **Remediasi**: saat anggota dihapus, cabut sesi, token, API key, dan share link miliknya. Endpoint harus memeriksa keanggotaan terkini, dan token akses sebaiknya berumur pendek.

## Lab 5 · Eskalasi akses guest

- **Setup**: proyek 501 milik Alice. Role awal: alice=owner, bob=member, guest=guest.
- **Akun**: Guest (penyerang), Alice (akses sah).
- **Langkah**:
  1. Sebagai Guest: `GET /api/lab5/projects/501/settings` → 403 (belum admin).
  2. Sebagai Guest: `PATCH /api/lab5/projects/501/members/guest` body `{"role":"admin"}`.
  3. Sebagai Guest: `GET /api/lab5/projects/501/settings`.
  4. Sebagai Alice: `PATCH /api/lab5/projects/501/members/bob` body `{"role":"admin"}`.
- **Hasil Rentan**: langkah 2 → **200**, guest menjadi admin. Langkah 3 → 200 berisi `FLAG{guest-jadi-admin}`.
- **Hasil Aman**: langkah 2 → **403** "Hanya owner/admin yang boleh mengubah role". Langkah 3 tetap 403. Langkah 4 (owner) → 200. Mengubah role diri sendiri selalu ditolak, bahkan jika guest sudah terlanjur admin dari percobaan di mode Rentan.
- **Penjelasan**: mode rentan hanya memeriksa bahwa requester tercatat di proyek, dan guest pun tercatat. Ini contoh *broken function level authorization* yang digabung dengan *mass assignment* role.
- **Remediasi**: batasi manajemen anggota ke owner/admin secara eksplisit, larang perubahan role diri sendiri, dan whitelist field yang boleh diubah.

## Lab 6 · Undangan anggota kedaluwarsa & dipakai ulang

- **Setup**: Tim Finansial (anggota: Alice). Tanggal lab ditetapkan **2025-06-15**. Token:
  - `INV-EXPIRED-61`: kedaluwarsa 2025-01-31.
  - `INV-USED-62`: sudah dipakai.
  - `INV-VALID-63`: valid sampai 2025-12-31, belum dipakai.
- **Akun**: Bob.
- **Langkah**:
  1. Sebagai Bob: `GET /api/lab6/invites` untuk melihat status token dan anggota tim.
  2. Sebagai Bob: `POST /api/lab6/invites/accept` body `{"token":"INV-EXPIRED-61"}`.
  3. Sebagai Bob: `POST /api/lab6/invites/accept` body `{"token":"INV-USED-62"}`.
  4. Sebagai Bob: `POST /api/lab6/invites/accept` body `{"token":"INV-VALID-63"}`, lalu kirim ulang.
- **Hasil Rentan**: langkah 2 dan 3 → **200**, Bob masuk tim memakai token yang tidak sah.
- **Hasil Aman**: langkah 2 → **403** "Undangan sudah kedaluwarsa", langkah 3 → **403** "Undangan sudah dipakai". Langkah 4 pertama → 200 (sah), pengiriman ulang → 403.
- **Penjelasan**: mode rentan hanya memeriksa bahwa token ada.
- **Remediasi**: simpan `expires_at` dan `used_at`, validasi keduanya secara atomik, ikat undangan ke email penerima, dan buat token acak yang panjang.

## Lab 7 · Otorisasi export/download

- **Setup**: laporan 701 (gaji, milik Alice), laporan 702 (milik Bob).
- **Akun**: Bob, Alice.
- **Langkah**:
  1. Sebagai Bob: `POST /api/lab7/reports/701/export` → **403** di kedua mode (endpoint pembuat export sudah aman).
  2. Sebagai Bob: `POST /api/lab7/reports/702/export` → 200, `download_url: /api/lab7/exports/exp-702.csv`. Dari sini terlihat pola URL download.
  3. Sebagai Bob: `GET /api/lab7/exports/exp-701.csv`.
  4. Sebagai Alice: `GET /api/lab7/exports/exp-701.csv`.
- **Hasil Rentan**: langkah 3 → **200**, CSV gaji Alice termasuk `FLAG{export-tanpa-authz}`.
- **Hasil Aman**: langkah 3 → **404**. Langkah 4 tetap 200 dengan CSV.
- **Penjelasan**: tombol/endpoint "buat export" diamankan, tetapi endpoint unduhan file dengan URL yang mudah ditebak lupa diperiksa.
- **Remediasi**: otorisasi di setiap endpoint yang menyajikan data, termasuk file. Gunakan URL bertanda tangan berumur pendek yang terikat ke user.

## Lab 8 · Kebocoran item pribadi lewat search/list

- **Setup**: catatan 801 (Alice, pribadi, "Gaji & bonus 2025"), 802 (Alice, publik), 803 (Bob, pribadi), 804 (Bob, publik).
- **Akun**: Bob, Alice.
- **Langkah**:
  1. Sebagai Bob: `GET /api/lab8/search?q=kopi` → hasil wajar.
  2. Sebagai Bob: `GET /api/lab8/search?q=gaji`.
  3. Sebagai Alice: `GET /api/lab8/search?q=bonus`.
- **Hasil Rentan**: langkah 2 → hasil memuat catatan **801** milik Alice (`FLAG{search-bocor}`).
- **Hasil Aman**: langkah 2 → status 200, tetapi hanya catatan 803 milik Bob yang muncul. Item terlarang difilter, dan ini bentuk penolakan yang benar untuk endpoint list. Langkah 3 → catatan 801 muncul untuk pemiliknya.
- **Penjelasan**: endpoint search/list dibuat terpisah dari endpoint detail dan lupa menerapkan filter otorisasi yang sama.
- **Remediasi**: filter di layer query (`owner = user OR public = true`). Pakai satu fungsi policy yang sama untuk detail, list, search, autocomplete, dan count.

---

## Referensi endpoint

| Method | Path | Keterangan |
|--------|------|------------|
| GET | `/api/health` | Status server |
| GET | `/api/catalog` | Ringkasan objek seed (tanpa isi rahasia) |
| POST | `/api/reset` | Body `{}` untuk semua lab, atau `{"lab": N}` untuk satu lab |

Semua endpoint `/api/labN/...` membutuhkan header `X-Lab-User` dan menerima `X-Lab-Mode` (default `fixed`). Response menyertakan header `X-Lab-Event`.
