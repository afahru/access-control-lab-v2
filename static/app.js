"use strict";
// access-control-lab-v2 — frontend tanpa dependensi. Hanya fetch ke origin sendiri.

const STORAGE_KEY = "acl-lab-v2-progress";
const PREFS_KEY = "acl-lab-v2-prefs";
const POINTS = { exploit: 50, blocked: 50 };

const LABS = [
  {
    id: 1, short: "IDOR dokumen profil",
    title: "Lab 1 · IDOR pada dokumen profil",
    objective: "Sebagai Bob, baca dokumen profil pribadi milik Alice (ID 101) hanya dengan mengganti ID di URL.",
    secure: "Server memeriksa bahwa pemilik dokumen = user yang login. Bob mendapat 404 (bukan 403) agar keberadaan dokumen orang lain tidak bocor. Alice tetap bisa membuka dokumen 101.",
    explain: "IDOR (Insecure Direct Object Reference) terjadi saat aplikasi memakai ID dari klien untuk mengambil objek tanpa memeriksa apakah user berhak atas objek itu. Mode rentan hanya memeriksa \"sudah login\".",
    hints: ["Buka dokumen milik Bob sendiri dulu (ID 102) dan perhatikan pola URL-nya.", "Ganti angka di akhir path. ID dokumen berurutan."],
    solution: ["Mode Rentan, akun Bob: GET /api/lab1/documents/102 (milik sendiri, 200).", "Masih sebagai Bob: GET /api/lab1/documents/101 → 200 dan berisi FLAG{idor-profil-alice}.", "Ganti ke mode Aman, ulangi request yang sama → 404.", "Ganti akun ke Alice → GET 101 tetap 200."],
    fix: "Ambil objek dengan filter kepemilikan di query (mis. WHERE id = ? AND owner_id = ?), kembalikan 404 bila tidak cocok, dan gunakan ID acak (UUID) sebagai lapisan tambahan, bukan pengganti otorisasi.",
    columns: ["id", "owner", "title"],
    presets: [
      { user: "bob", method: "GET", path: "/api/lab1/documents/102", label: "Lihat dokumen sendiri" },
      { user: "bob", method: "GET", path: "/api/lab1/documents/101", label: "Serang: baca dokumen Alice" },
      { user: "alice", method: "GET", path: "/api/lab1/documents/101", label: "Akses sah pemilik" },
    ],
  },
  {
    id: 2, short: "BOLA invoice",
    title: "Lab 2 · BOLA pada objek invoice",
    objective: "Sebagai Bob, ambil invoice INV 5001 milik Alice (berisi alamat dan nominal) lewat API invoice.",
    secure: "Setiap request ke objek invoice memeriksa otorisasi level objek. Bob mendapat 403 untuk invoice 5001; Alice tetap mendapat 200.",
    explain: "BOLA (Broken Object Level Authorization) adalah risiko #1 di OWASP API Security Top 10. Endpoint API menerima ID objek dan lupa memeriksa hubungan user ↔ objek.",
    hints: ["Bob punya invoice 5002. Coba ID tetangganya.", "Perhatikan field 'owner' pada response."],
    solution: ["Mode Rentan, akun Bob: GET /api/lab2/invoices/5001 → 200, berisi FLAG{bola-invoice-alice}.", "Mode Aman, ulangi → 403.", "Akun Alice: GET /api/lab2/invoices/5001 → 200."],
    fix: "Terapkan pengecekan otorisasi terpusat (middleware/policy) untuk setiap handler yang menerima ID objek; tulis test otomatis \"user A tidak bisa membaca objek user B\" untuk setiap endpoint.",
    columns: ["id", "owner", "item"],
    presets: [
      { user: "bob", method: "GET", path: "/api/lab2/invoices/5002", label: "Lihat invoice sendiri" },
      { user: "bob", method: "GET", path: "/api/lab2/invoices/5001", label: "Serang: ambil invoice Alice" },
      { user: "alice", method: "GET", path: "/api/lab2/invoices/5001", label: "Akses sah pemilik" },
    ],
  },
  {
    id: 3, short: "Downgrade izin berbagi",
    title: "Lab 3 · Downgrade izin berbagi (editor → viewer)",
    objective: "Alice menurunkan role Bob dari editor menjadi viewer pada dokumen 301. Buktikan Bob masih bisa mengedit dokumen.",
    secure: "Setelah diturunkan menjadi viewer, PUT oleh Bob ditolak 403. Bob masih boleh membaca (GET 200) dan Alice tetap bisa mengedit (PUT 200).",
    explain: "Mode rentan hanya memeriksa \"apakah user ada di daftar share\" tanpa melihat role-nya. Pola serupa muncul saat role di-cache di sesi/token dan tidak diperbarui setelah izin diubah.",
    hints: ["Langkah pertama harus dilakukan Alice: ubah role Bob menjadi viewer.", "Lalu sebagai Bob, kirim PUT dengan body {\"content\": \"...\"}."],
    solution: ["Akun Alice: POST /api/lab3/docs/301/share body {\"user\":\"bob\",\"role\":\"viewer\"} → 200.", "Mode Rentan, akun Bob: PUT /api/lab3/docs/301 body {\"content\":\"diubah oleh Bob\"} → 200 (serangan berhasil).", "Mode Aman, ulangi PUT sebagai Bob → 403.", "Akun Alice: PUT /api/lab3/docs/301 → 200."],
    fix: "Evaluasi role terkini dari sumber kebenaran pada setiap operasi tulis, periksa izin spesifik (can_edit) bukan sekadar keanggotaan, dan invalidasi cache/sesi saat izin berubah.",
    columns: ["id", "owner", "title", "shares"],
    presets: [
      { user: "alice", method: "POST", path: "/api/lab3/docs/301/share", body: { user: "bob", role: "viewer" }, label: "Turunkan Bob ke viewer" },
      { user: "bob", method: "GET", path: "/api/lab3/docs/301", label: "Cek role Bob (harus viewer)" },
      { user: "bob", method: "PUT", path: "/api/lab3/docs/301", body: { content: "Diubah oleh Bob (viewer)!" }, label: "Serang: edit sebagai viewer" },
      { user: "alice", method: "PUT", path: "/api/lab3/docs/301", body: { content: "Revisi resmi oleh Alice." }, label: "Akses sah pemilik mengedit" },
    ],
  },
  {
    id: 4, short: "Revokasi anggota",
    title: "Lab 4 · Anggota yang dihapus masih punya akses",
    objective: "Alice menghapus Bob dari workspace 401. Buktikan Bob masih bisa membaca file rahasia workspace.",
    secure: "Endpoint file memeriksa keanggotaan terkini (bukan grant lama), dan idealnya grant/token anggota ikut dicabut saat dihapus. Bob mendapat 403; Alice tetap 200.",
    explain: "Mode rentan menghapus Bob dari daftar anggota tetapi grant akses yang diterbitkan saat bergabung tidak pernah dicabut, dan endpoint file mempercayai grant tersebut.",
    hints: ["Hapus Bob sebagai Alice dengan method DELETE.", "Cek GET /api/lab4/workspaces/401: Bob sudah tidak tercantum. Lalu coba akses file sebagai Bob."],
    solution: ["Mode Rentan, akun Alice: DELETE /api/lab4/workspaces/401/members/bob → 200.", "Akun Bob: GET /api/lab4/workspaces/401/files → 200 berisi FLAG{revocation-bob-masih-masuk}.", "Mode Aman, ulangi GET sebagai Bob → 403 (grant lama diabaikan).", "Akun Alice: GET files → 200."],
    fix: "Cabut sesi, token, API key, dan share link milik anggota saat dihapus; periksa keanggotaan dari sumber kebenaran pada setiap request; buat token akses berumur pendek.",
    columns: ["id", "owner", "name", "members"],
    presets: [
      { user: "bob", method: "GET", path: "/api/lab4/workspaces/401/files", label: "Bob membaca file (masih anggota)" },
      { user: "alice", method: "DELETE", path: "/api/lab4/workspaces/401/members/bob", label: "Hapus Bob dari workspace" },
      { user: "bob", method: "GET", path: "/api/lab4/workspaces/401/files", label: "Serang: akses setelah dihapus" },
      { user: "alice", method: "GET", path: "/api/lab4/workspaces/401/files", label: "Akses sah pemilik" },
    ],
  },
  {
    id: 5, short: "Eskalasi guest",
    title: "Lab 5 · Eskalasi akses guest",
    objective: "Sebagai Guest di proyek 501, naikkan role Anda sendiri menjadi admin lalu baca pengaturan rahasia proyek.",
    secure: "Hanya owner/admin yang boleh mengubah role, dan tidak ada yang boleh mengubah role dirinya sendiri. Guest mendapat 403 saat PATCH role; Alice (owner) tetap bisa mengubah role anggota.",
    explain: "Mode rentan hanya memeriksa bahwa requester tercatat di proyek (guest pun tercatat), bukan bahwa requester punya hak mengelola anggota. Ini contoh broken function level authorization + mass assignment role.",
    hints: ["Endpoint pengubah role: PATCH /api/lab5/projects/501/members/{user}.", "Guest bisa menargetkan dirinya sendiri.", "Di mode Aman, perubahan role diri sendiri selalu ditolak, bahkan jika guest sudah terlanjur menjadi admin di mode Rentan."],
    solution: ["Mode Rentan, akun Guest: GET /api/lab5/projects/501/settings → 403 (belum admin).", "Guest: PATCH /api/lab5/projects/501/members/guest body {\"role\":\"admin\"} → 200.", "Guest: GET settings → 200 berisi FLAG{guest-jadi-admin}.", "Ganti ke mode Aman, ulangi PATCH yang sama → 403.", "Akun Alice: PATCH .../members/bob body {\"role\":\"admin\"} → 200 (akses sah)."],
    fix: "Batasi operasi manajemen anggota ke role owner/admin secara eksplisit di server, jangan izinkan user mengubah role dirinya sendiri, dan whitelist field yang boleh diubah (hindari mass assignment).",
    columns: ["id", "owner", "name", "roles"],
    presets: [
      { user: "guest", method: "GET", path: "/api/lab5/projects/501/settings", label: "Guest coba baca pengaturan" },
      { user: "guest", method: "PATCH", path: "/api/lab5/projects/501/members/guest", body: { role: "admin" }, label: "Serang: guest jadikan diri admin" },
      { user: "guest", method: "GET", path: "/api/lab5/projects/501/settings", label: "Guest baca pengaturan lagi" },
      { user: "alice", method: "PATCH", path: "/api/lab5/projects/501/members/bob", body: { role: "admin" }, label: "Akses sah: owner ubah role Bob" },
    ],
  },
  {
    id: 6, short: "Undangan kedaluwarsa/reuse",
    title: "Lab 6 · Undangan anggota kedaluwarsa & dipakai ulang",
    objective: "Sebagai Bob, bergabung ke Tim Finansial memakai token undangan yang sudah kedaluwarsa (INV-EXPIRED-61) atau sudah dipakai (INV-USED-62).",
    secure: "Server menolak token yang kedaluwarsa atau sudah dipakai dengan 403, dan menandai token sekali pakai setelah diterima. Token valid INV-VALID-63 tetap bisa dipakai satu kali.",
    explain: "Mode rentan hanya memeriksa bahwa token ada di database. Tanggal hari ini di lab ditetapkan 2025-06-15 agar hasil deterministik.",
    hints: ["Lihat tabel objek: kolom expires dan used.", "Body request: {\"token\": \"...\"}."],
    solution: ["Mode Rentan, akun Bob: POST /api/lab6/invites/accept body {\"token\":\"INV-EXPIRED-61\"} → 200, Bob masuk tim.", "Mode Aman: kirim token INV-USED-62 → 403 \"Undangan sudah dipakai\".", "Mode Aman: token INV-VALID-63 → 200 (akses sah), kirim lagi → 403 (tidak bisa dipakai ulang)."],
    fix: "Simpan expires_at dan used_at, validasi keduanya secara atomik saat menerima undangan, ikat undangan ke email penerima, dan buat token acak panjang.",
    columns: ["id", "expires", "used"],
    presets: [
      { user: "bob", method: "GET", path: "/api/lab6/invites", label: "Lihat status undangan & tim" },
      { user: "bob", method: "POST", path: "/api/lab6/invites/accept", body: { token: "INV-EXPIRED-61" }, label: "Serang: token kedaluwarsa" },
      { user: "bob", method: "POST", path: "/api/lab6/invites/accept", body: { token: "INV-USED-62" }, label: "Serang: token sudah dipakai" },
      { user: "bob", method: "POST", path: "/api/lab6/invites/accept", body: { token: "INV-VALID-63" }, label: "Akses sah: token valid" },
    ],
  },
  {
    id: 7, short: "Otorisasi export/download",
    title: "Lab 7 · Otorisasi export/download",
    objective: "Endpoint pembuat export (POST /export) sudah aman. Sebagai Bob, unduh file CSV laporan gaji milik Alice (laporan 701) langsung dari endpoint download.",
    secure: "Endpoint download memeriksa kepemilikan sama seperti endpoint export. Bob mendapat 404; Alice tetap bisa mengunduh CSV.",
    explain: "Pengembang sering mengamankan tombol/endpoint \"buat export\" tetapi lupa endpoint unduhan file yang URL-nya mudah ditebak (exp-{id}.csv).",
    hints: ["Coba export laporan Alice sebagai Bob: ditolak. Ekspor laporan sendiri (702) untuk melihat pola URL download.", "Ganti ID pada URL download."],
    solution: ["Akun Bob: POST /api/lab7/reports/701/export → 403 (aman di kedua mode).", "Bob: POST /api/lab7/reports/702/export → 200, download_url /api/lab7/exports/exp-702.csv.", "Mode Rentan, Bob: GET /api/lab7/exports/exp-701.csv → 200 CSV berisi FLAG{export-tanpa-authz}.", "Mode Aman → 404. Akun Alice → 200."],
    fix: "Terapkan otorisasi di setiap endpoint yang menyajikan data, termasuk download/file; gunakan URL bertanda tangan berumur pendek yang terikat ke user, dan jangan mengandalkan URL yang tidak ditautkan.",
    columns: ["id", "owner", "name"],
    presets: [
      { user: "bob", method: "POST", path: "/api/lab7/reports/701/export", label: "Bob coba export laporan Alice" },
      { user: "bob", method: "POST", path: "/api/lab7/reports/702/export", label: "Bob export laporan sendiri" },
      { user: "bob", method: "GET", path: "/api/lab7/exports/exp-701.csv", label: "Serang: unduh CSV Alice" },
      { user: "alice", method: "GET", path: "/api/lab7/exports/exp-701.csv", label: "Akses sah pemilik" },
    ],
  },
  {
    id: 8, short: "Kebocoran search/list",
    title: "Lab 8 · Kebocoran item pribadi lewat search/list",
    objective: "Sebagai Bob, temukan catatan pribadi Alice tentang gaji melalui fitur pencarian.",
    secure: "Hasil pencarian difilter: hanya item publik atau milik user sendiri. Bob tidak melihat catatan 801; Alice tetap menemukan catatan pribadinya sendiri.",
    explain: "Endpoint list/search sering dibuat terpisah dari endpoint detail dan lupa menerapkan filter otorisasi yang sama. Dalam mode Aman, status tetap 200 tetapi item terlarang tidak muncul (ini juga bentuk penolakan yang benar).",
    hints: ["Cari kata kunci umum seperti \"gaji\".", "Perhatikan field owner dan private pada setiap hasil."],
    solution: ["Mode Rentan, akun Bob: GET /api/lab8/search?q=gaji → hasil memuat catatan 801 milik Alice (FLAG{search-bocor}).", "Mode Aman: request yang sama → hanya catatan 803 milik Bob.", "Akun Alice: GET /api/lab8/search?q=bonus → catatan pribadi 801 miliknya muncul (akses sah)."],
    fix: "Terapkan filter otorisasi di layer query (owner = user OR public), gunakan satu fungsi policy yang sama untuk detail, list, search, autocomplete, dan count.",
    columns: ["id", "owner", "private", "title"],
    presets: [
      { user: "bob", method: "GET", path: "/api/lab8/search?q=kopi", label: "Cari hal yang wajar" },
      { user: "bob", method: "GET", path: "/api/lab8/search?q=gaji", label: "Serang: cari \"gaji\"" },
      { user: "alice", method: "GET", path: "/api/lab8/search?q=bonus", label: "Akses sah: Alice cari catatannya" },
    ],
  },
];

const $ = (id) => document.getElementById(id);
const el = (tag, props = {}, ...kids) => {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") n.className = v;
    else if (k.startsWith("aria-") || k === "role") n.setAttribute(k, v);
    else n[k] = v;
  }
  for (const k of kids) n.append(k);
  return n;
};

function loadJSON(key, fallback) {
  try { return JSON.parse(localStorage.getItem(key)) || fallback; } catch { return fallback; }
}
let progress = loadJSON(STORAGE_KEY, {});
const prefs = loadJSON(PREFS_KEY, { mode: "vulnerable", user: "alice", lab: 1 });
let current = LABS.find((l) => l.id === prefs.lab) || LABS[0];
let catalog = {};
const history = [];

const getMode = () => document.querySelector('input[name="mode"]:checked').value;
const getUser = () => document.querySelector('input[name="user"]:checked').value;
const savePrefs = () => localStorage.setItem(PREFS_KEY, JSON.stringify({ mode: getMode(), user: getUser(), lab: current.id }));
const saveProgress = () => localStorage.setItem(STORAGE_KEY, JSON.stringify(progress));

function labPoints(id) {
  const p = progress[id] || {};
  return (p.exploit ? POINTS.exploit : 0) + (p.blocked ? POINTS.blocked : 0);
}

function renderScore() {
  const total = LABS.reduce((s, l) => s + labPoints(l.id), 0);
  $("score").textContent = total;
  $("score-bar").setAttribute("aria-valuenow", String(total));
  $("score-fill").style.width = (total / 8) + "%";
}

function renderNav() {
  const list = $("lab-list");
  list.replaceChildren();
  for (const lab of LABS) {
    const pts = labPoints(lab.id);
    const done = pts === 100;
    const btn = el("button", { type: "button", "aria-current": String(lab.id === current.id) },
      el("span", { class: "num" }, String(lab.id)),
      el("span", {}, lab.short),
      el("span", { class: "pts" }, done ? "Selesai" : pts + "/100"));
    btn.setAttribute("aria-label", `Lab ${lab.id}: ${lab.short}, ${pts} dari 100 poin${done ? ", selesai" : ""}`);
    btn.addEventListener("click", () => selectLab(lab.id));
    list.append(el("li", { class: done ? "done" : "" }, btn));
  }
}

function renderStatus() {
  const p = progress[current.id] || {};
  $("lab-status").replaceChildren(
    el("span", { class: "badge" + (p.exploit ? " ok" : "") }, (p.exploit ? "Selesai: " : "Belum: ") + "eksploit di mode Rentan (+50)"),
    el("span", { class: "badge" + (p.blocked ? " ok" : "") }, (p.blocked ? "Selesai: " : "Belum: ") + "terblokir di mode Aman (+50)"),
  );
}

function fmtCell(v) {
  if (v && typeof v === "object") {
    if (Array.isArray(v)) return v.join(", ");
    return Object.entries(v).map(([k, x]) => `${k}: ${x}`).join(", ");
  }
  return String(v);
}

function renderObjects() {
  const rows = catalog[String(current.id)] || [];
  const thead = el("thead", {}, el("tr", {}, ...current.columns.map((c) => el("th", { scope: "col" }, c))));
  const tbody = el("tbody");
  for (const r of rows) {
    tbody.append(el("tr", {}, ...current.columns.map((c, i) =>
      el("td", {}, i === 0 ? el("code", {}, fmtCell(r[c])) : fmtCell(r[c])))));
  }
  const table = el("table", {}, el("caption", { class: "sr-only" }, "Objek seed lab " + current.id), thead, tbody);
  $("objects").replaceChildren(table);
}

function renderLab() {
  $("lab-title").textContent = current.title;
  $("lab-objective").textContent = "Tujuan: " + current.objective;
  $("lab-secure").textContent = current.secure;
  $("lab-explain").textContent = current.explain;
  $("lab-fix").textContent = current.fix;
  $("lab-note").textContent = current.note || "";
  $("lab-hints").replaceChildren(...current.hints.map((h) => el("li", {}, h)));
  $("lab-solution").replaceChildren(...current.solution.map((h) => el("li", {}, h)));
  const names = { alice: "Alice", bob: "Bob", guest: "Guest" };
  $("presets").replaceChildren(...current.presets.map((p) => {
    const b = el("button", { type: "button" },
      el("span", { class: "who" }, names[p.user] + ": "), p.label, el("br"),
      el("code", {}, p.method + " " + p.path + (p.body ? " " + JSON.stringify(p.body) : "")));
    b.addEventListener("click", () => applyPreset(p));
    return el("li", {}, b);
  }));
  applyPreset(current.presets[0], false);
  renderStatus();
  renderObjects();
}

function setUser(u) {
  const r = document.querySelector(`input[name="user"][value="${u}"]`);
  if (r) r.checked = true;
  updateHeaders();
  savePrefs();
}

function applyPreset(p, focus = true) {
  setUser(p.user);
  $("req-method").value = p.method;
  $("req-path").value = p.path;
  $("req-body").value = p.body ? JSON.stringify(p.body, null, 2) : "";
  if (focus) $("req-path").focus();
}

function updateHeaders() {
  $("req-headers").textContent = `Header otomatis → X-Lab-User: ${getUser()} · X-Lab-Mode: ${getMode()}`;
}

function updateModeBanner() {
  const mode = getMode();
  const b = $("mode-desc");
  b.className = "mode-banner " + mode;
  b.textContent = mode === "vulnerable"
    ? "PERINGATAN · Mode global: RENTAN. Semua lab memakai logika otorisasi yang sengaja cacat. Eksploit di sini untuk +50 poin per lab."
    : "Mode global: AMAN (fixed). Semua lab memakai otorisasi yang benar. Ulangi serangan untuk membuktikan terblokir (+50 poin per lab).";
  updateHeaders();
}

function selectLab(id) {
  current = LABS.find((l) => l.id === id);
  savePrefs();
  renderNav();
  renderLab();
  $("lab-content").focus();
}

async function refreshCatalog() {
  try {
    const r = await fetch("/api/catalog");
    catalog = await r.json();
  } catch {
    catalog = {};
  }
  renderObjects();
}

function recordEvent(path, mode, event) {
  const m = /^\/api\/lab(\d)\//.exec(path);
  if (!m) return "";
  const id = Number(m[1]);
  const p = progress[id] || (progress[id] = {});
  let msg = "";
  if (event === "exploit" && mode === "vulnerable" && !p.exploit) { p.exploit = true; msg = `+50 poin: eksploit Lab ${id} berhasil`; }
  if (event === "blocked" && mode === "fixed" && !p.blocked) { p.blocked = true; msg = `+50 poin: serangan Lab ${id} terblokir di mode Aman`; }
  saveProgress();
  renderScore();
  renderNav();
  renderStatus();
  return msg;
}

const EVENT_TEXT = {
  exploit: "SERANGAN BERHASIL (akses tidak sah lolos)",
  blocked: "SERANGAN TERBLOKIR oleh otorisasi",
  legit: "akses sah",
  denied: "ditolak",
  neutral: "-",
  error: "error request",
};

async function sendRequest(ev) {
  ev.preventDefault();
  const method = $("req-method").value;
  const path = $("req-path").value.trim();
  if (!path.startsWith("/api/")) { $("resp-meta").textContent = "Path harus diawali /api/"; return; }
  const mode = getMode();
  const user = getUser();
  const opts = { method, headers: { "X-Lab-User": user, "X-Lab-Mode": mode } };
  const raw = $("req-body").value.trim();
  if (["POST", "PUT", "PATCH"].includes(method) && raw) {
    try { JSON.parse(raw); } catch { $("resp-meta").textContent = "Body bukan JSON valid."; return; }
    opts.headers["Content-Type"] = "application/json";
    opts.body = raw;
  }
  let status, text, event;
  try {
    const r = await fetch(path, opts);
    status = r.status;
    event = r.headers.get("X-Lab-Event") || "neutral";
    text = await r.text();
    try { text = JSON.stringify(JSON.parse(text), null, 2); } catch { /* bukan JSON, mis. CSV */ }
  } catch (e) {
    status = 0; event = "error"; text = "Gagal menghubungi server lokal: " + e.message;
  }
  const msg = recordEvent(path, mode, event);
  const cls = "status s" + String(status).charAt(0);
  $("resp-meta").replaceChildren(
    el("span", {}, `${method} ${path}`),
    el("span", { class: cls }, `HTTP ${status}`),
    el("span", {}, `akun=${user} · mode=${mode}`),
    el("span", { class: "event" }, "Hasil: " + (EVENT_TEXT[event] || event)),
    ...(msg ? [el("strong", {}, msg)] : []));
  $("resp-body").textContent = text;
  history.unshift(`${user} · ${mode} · ${method} ${path} → ${status} (${event})`);
  history.length = Math.min(history.length, 15);
  $("history").replaceChildren(...history.map((h) => el("li", {}, h)));
  refreshCatalog();
}

async function resetServer(lab) {
  await fetch("/api/reset", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(lab ? { lab } : {}) });
  await refreshCatalog();
}

function init() {
  document.querySelector(`input[name="mode"][value="${prefs.mode}"]`).checked = true;
  setUser(prefs.user);
  document.querySelectorAll('input[name="mode"]').forEach((r) => r.addEventListener("change", () => { updateModeBanner(); savePrefs(); }));
  document.querySelectorAll('input[name="user"]').forEach((r) => r.addEventListener("change", () => { updateHeaders(); savePrefs(); }));
  $("req-form").addEventListener("submit", sendRequest);
  $("reset-lab").addEventListener("click", async () => {
    await resetServer(current.id);
    $("resp-meta").textContent = `Data server Lab ${current.id} dikembalikan ke seed awal.`;
    $("resp-body").textContent = "";
  });
  $("reset-data").addEventListener("click", async () => {
    await resetServer(null);
    $("resp-meta").textContent = "Data server semua lab dikembalikan ke seed awal.";
    $("resp-body").textContent = "";
  });
  $("reset-all").addEventListener("click", async () => {
    if (!confirm("Hapus semua progres & skor, lalu reset data server?")) return;
    progress = {};
    saveProgress();
    await resetServer(null);
    renderScore(); renderNav(); renderStatus();
    $("resp-meta").textContent = "Progres dan data server direset.";
    $("resp-body").textContent = "";
  });
  updateModeBanner();
  renderScore();
  renderNav();
  renderLab();
  refreshCatalog();
}

init();
