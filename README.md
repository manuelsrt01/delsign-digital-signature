# DelSign — Sistem Tanda Tangan Digital & Validasi Dokumen Akademik

**DelSign** adalah aplikasi web full-stack berbasis **SvelteKit** dan **Tailwind CSS** untuk membangkitkan pasangan kunci, menandatangani dokumen akademik/sertifikat digital secara *detached* (`.sig.json`), serta memverifikasi keaslian dan integritas dokumen secara transparan menggunakan **ECDSA kurva NIST P-256** dan **SHA-256** melalui **Web Crypto API (`window.crypto.subtle`)**.

> **Prinsip Keamanan Utama:** Seluruh operasi kriptografi (pembangkitan kunci, penghitungan hash SHA-256, penandatanganan ECDSA, dan verifikasi ECDSA) berjalan **100% di sisi klien (browser)**. Kunci privat **tidak pernah** dikirim atau disimpan di server.

---

## Daftar Isi
1. [Arsitektur Sistem](#1-arsitektur-sistem)
2. [Landasan Matematis: Mengapa ECDSA Memvalidasi Koordinat ($v = r$) Tanpa Dekripsi](#2-landasan-matematis-mengapa-ecdsa-memvalidasi-koordinat-v--r-tanpa-dekripsi)
3. [Analisis Keamanan](#3-analisis-keamanan)
4. [Struktur Proyek](#4-struktur-proyek)
5. [Instalasi Lokal & Deployment ke Vercel](#5-instalasi-lokal--deployment-ke-vercel)
6. [Panduan 3 Skenario Pengujian Wajib](#6-panduan-3-skenario-pengujian-wajib)

---

## 1. Arsitektur Sistem

```
┌────────────────────────────────────────────────────────────────────────────┐
│                           CLIENT / BROWSER (100% Crypto)                   │
│                                                                            │
│  ┌─────────────────────┐  ┌─────────────────────┐  ┌────────────────────┐  │
│  │ Tab 1: Key Pair Gen │  │ Tab 2: Sign (Alice) │  │ Tab 3: Verify (Bob)│  │
│  │ • generateKey P-256 │  │ • digest SHA-256    │  │ • digest SHA-256   │  │
│  │ • Export JWK & PEM  │  │ • subtle.sign ECDSA │  │ • subtle.verify    │  │
│  │ • KeyIdenticon 5x5  │  │ • Split r || s      │  │ • Tamper 1-Byte    │  │
│  └──────────┬──────────┘  └──────────┬──────────┘  └─────────┬──────────┘  │
│             │                        │                       │             │
│             ▼                        ▼                       ▼             │
│  ┌──────────────────────────────────────────────────────────────────────┐  │
│  │           src/lib/crypto.js (Web Crypto API / crypto.subtle)         │  │
│  │      + CryptoXRayPanel (Inspeksi e, r, s, Q(x,y), v == r)            │  │
│  │      + AvalancheMeter (Hamming Distance 256-bit SHA-256)             │  │
│  └───────────────────────────┬──────────────────────────────────────────┘  │
│                              │ Hanya Kunci Publik (tanpa field "d")        │
│                              │ + Hybrid Sync (localStorage)                │
└──────────────────────────────┼─────────────────────────────────────────────┘
                               │ GET / POST /api/keys
                               ▼
┌────────────────────────────────────────────────────────────────────────────┐
│                     SVELTEKIT SERVER / VERCEL SERVERLESS                   │
│  • src/routes/api/keys/+server.js : Validasi ketat (tolak HTTP 400 jika    │
│    mengandung field kunci privat "d") & cek titik kurva P-256.             │
│  • src/lib/server/keystore.js     : Simpan ke data/public-keys.json        │
│    dengan fallback otomatis ke in-memory store di lingkungan serverless.   │
└────────────────────────────────────────────────────────────────────────────┘
```

### Komponen Utama
- **Modul Kriptografi Inti (`src/lib/crypto.js`)**:
  - `generateECDSAKeyPair()` & `generateKeyFingerprint(publicKeyJwk)`: Membangkitkan kunci ECDSA P-256, mengekspor format JWK dan PEM (`PKCS#8` & `SPKI`), serta menghitung fingerprint 8-byte pertama SHA-256 dari JSON kanonikal `{ crv, kty, x, y }` (RFC 7638).
  - `importPrivateKey()` & `importPublicKey()`: Mendukung format `.jwk`/`.json` dan `.pem` secara mulus beserta konversi kembali PEM kunci publik ke JWK untuk menampilkan koordinat $Q(x, y)$ dan fingerprint di antarmuka.
  - `hashDocument(arrayBuffer)`: Menghitung SHA-256 dokumen biner/teks apa pun (PDF, DOCX, PNG/JPG, TXT).
  - `signDocument()`: Menghasilkan *detached signature* `.sig.json` menggunakan `crypto.subtle.sign` dan memisahkan format IEEE P1363 (64 byte) menjadi komponen 32-byte `r` dan 32-byte `s`.
  - `verifyDocument()`: Menghitung ulang SHA-256 dokumen secara independen, merekonstruksi 64-byte signature dari `(r, s)`, dan menjalankan `crypto.subtle.verify`. Status validitas **100% ditentukan oleh `crypto.subtle.verify`** (bukan perbandingan `referenceHashHex`).
  - `calculateAvalancheEffect()`: Menghitung *Hamming distance* dari 256-bit digest SHA-256 untuk membuktikan perubahan ~50% bit saat dokumen dimodifikasi 1 byte/karakter.
- **Direktori Kunci Publik Hybrid (`src/routes/api/keys/+server.js` & `src/lib/keyDirectory.js`)**:
  - Dilengkapi 2 *seed* kunci publik ECDSA P-256 asli: **Biro Administrasi Akademik (BAA)** dan **Panitia Seminar Nasional**.
  - Menggabungkan data server (`data/public-keys.json` / *in-memory fallback*) dengan `localStorage` browser agar kunci yang baru dipublikasikan tetap persisten lintas *cold start* di Vercel.
- **Visualisasi Edukatif (`src/lib/components/`)**:
  - `KeyIdenticon.svelte`: Avatar SVG simetris 5×5 deterministik berbasis fingerprint kunci publik.
  - `CryptoXRayPanel.svelte`: Panel inspeksi *real-time* nilai $e$, $(r, s)$, koordinat $Q(x, y)$, dan jejak langkah verifikasi matematis $v \equiv x_R \pmod n$.
  - `AvalancheMeter.svelte`: Indikator persentase bit berubah (zona ideal ~50%), perbandingan karakter hex, dan peta 256-bit.

---

## 2. Landasan Matematis: Mengapa ECDSA Memvalidasi Koordinat ($v = r$) Tanpa Dekripsi

Kesalahpahaman umum pada tanda tangan digital adalah menganggap penandatanganan sebagai *"mengenkripsi hash dengan kunci privat"* lalu verifikasi sebagai *"mendekripsi tanda tangan dengan kunci publik"*. Analogi tersebut **tidak berlaku pada ECDSA** (dan bahkan secara matematis keliru untuk menjelaskan cara kerja grup kurva eliptik).

Pada **ECDSA di atas kurva NIST P-256**, kurva didefinisikan pada medan hingga $\mathbb{F}_p$ dengan titik generator $G$ berorde bilangan prima $n$. Kunci privat adalah skalar rahasia $d \in [1, n-1]$, sedangkan kunci publik adalah titik kurva $Q = d \cdot G$. Karena **Elliptic Curve Discrete Logarithm Problem (ECDLP)**, sangat mudah menghitung $Q$ dari $d$, tetapi mustahil secara komputasi mencari $d$ dari $Q$.

### Proses Penandatanganan (Alice)
1. Hitung digest dokumen: $e = \text{SHA-256}(M)$ (diambil sebagai bilangan bulat modulo $n$).
2. Bangkitkan *ephemeral nonce* acak kriptografis $k \in [1, n-1]$ melalui CSPRNG.
3. Hitung titik kurva sementara $(x_1, y_1) = k \cdot G$, lalu tetapkan:
   $$r = x_1 \bmod n$$
4. Hitung bukti keterikatan kunci privat $d$ dan digest $e$:
   $$s = k^{-1}(e + r \cdot d) \bmod n$$
5. Pasangan $(r, s)$ adalah tanda tangan digital (64 byte dalam format IEEE P1363). Tidak ada ciphertext yang dapat "didekripsi" kembali menjadi $e$.

### Proses Verifikasi Koordinat (Bob)
Bob menerima dokumen $M$, tanda tangan $(r, s)$, dan kunci publik $Q$:
1. Pastikan $r, s \in [1, n-1]$ dan titik $Q$ berada pada kurva P-256.
2. Hitung ulang digest dokumen secara independen: $e = \text{SHA-256}(M)$.
3. Hitung invers modular $w = s^{-1} \bmod n$, lalu dua skalar pengali:
   $$u_1 = e \cdot w \bmod n \qquad \text{dan} \qquad u_2 = r \cdot w \bmod n$$
4. Hitung kombinasi linear titik pada kurva eliptik:
   $$R = u_1 \cdot G + u_2 \cdot Q$$
5. Mengapa titik $R$ harus sama dengan titik sementara $(x_1, y_1) = k \cdot G$ milik Alice jika tanda tangan asli?
   Karena $Q = d \cdot G$, maka:
   $$R = u_1 G + u_2 (d G) = (u_1 + u_2 d) G = (e \cdot s^{-1} + r \cdot d \cdot s^{-1}) G = (e + r d) s^{-1} G$$
   Substitusikan definisi $s = k^{-1}(e + r d) \iff s^{-1} = k(e + r d)^{-1} \pmod n$:
   $$R = (e + r d) \cdot k(e + r d)^{-1} G = k \cdot G = (x_1, y_1)$$
6. Ambil koordinat-$x$ dari titik $R$, yakni $v = x_R \bmod n$, lalu periksa kesamaan koordinat:
   $$v \stackrel{?}{=} r$$
   - Jika **$v = r$**, terbukti secara matematis bahwa penandatangan menguasai kunci privat $d$ yang berpasangan dengan $Q$ **dan** dokumen $M$ menghasilkan digest $e$ yang persis sama.
   - Jika dokumen diubah 1 bit saja ($e' \neq e$) atau kunci publik berbeda ($Q' \neq Q$), titik $R$ melompat ke titik kurva yang sama sekali berbeda sehingga $v \neq r$.

---

## 3. Analisis Keamanan

1. **Isolasi Kunci Privat 100% Client-Side**:
   - Kunci privat dibangkitkan, diimpor, dan dipakai hanya di dalam memori browser melalui `window.crypto.subtle`.
   - Endpoint `POST /api/keys` menerapkan pemeriksaan rekursif ketat dan langsung menolak request (`HTTP 400`) apabila payload mengandung atribut kunci privat (`d`, `privateKey`, header `PRIVATE KEY`), serta memvalidasi bahwa koordinat $(x, y)$ benar-benar berada pada kurva NIST P-256 sebelum disimpan.
2. **Keamanan Nonce Efemeral ($k$) via CSPRNG Native**:
   - Kegagalan klasik implementasi ECDSA buatan sendiri adalah kebocoran atau pengulangan nilai nonce $k$ (seperti kasus Sony PlayStation 3 tahun 2010), di mana dua tanda tangan dengan $k$ yang sama memungkinkan penyerang menghitung kunci privat $d$.
   - DelSign mendelegasikan pembuatan $k$ sepenuhnya kepada implementasi native C++/Rust browser di balik `window.crypto.subtle.sign`, yang menggunakan CSPRNG tingkat sistem operasi.
3. **Verifikasi Murni Kriptografis (Anti-Bypass)**:
   - Atribut `referenceHashHex` di dalam berkas `.sig.json` **hanya** digunakan oleh komponen UI `AvalancheMeter` untuk memvisualisasikan persentase perubahan bit.
   - Fungsi `verifyDocument()` sama sekali tidak memakai `referenceHashHex` dalam menentukan `isValid`. Sekalipun penyerang memodifikasi dokumen lalu ikut mengganti nilai `referenceHashHex` di dalam `.sig.json`, `crypto.subtle.verify` tetap mengembalikan `false` karena nilai $e$ yang dihitung ulang tidak cocok dengan komponen $(r, s)$.
4. **Pemilihan Kunci Publik Independen oleh Verifikator**:
   - Tab 3 mewajibkan verifikator memilih kunci publik dari **Direktori Publik Terdaftar** atau mengunggah berkas kunci publik tepercaya — tidak menggunakan `publicKeyJwk` yang tertanam di dalam `.sig.json`, sehingga mencegah serangan substitusi kunci (*self-signed spoofing*).

---

## 4. Struktur Proyek

```
delsign/
├── data/
│   └── public-keys.json              # Penyimpanan lokal direktori kunci publik (+ 2 data seed)
├── scripts/
│   ├── generate-seed.mjs             # Generator seed kunci publik ECDSA P-256 valid
│   └── test-crypto.mjs               # Pengujian otomatis seluruh fungsi kriptografi & 3 skenario
├── src/
│   ├── lib/
│   │   ├── components/
│   │   │   ├── tabs/
│   │   │   │   ├── KeyPairTab.svelte # Tab 1: Generator kunci + Direktori Publik
│   │   │   │   ├── SignTab.svelte    # Tab 2: Penandatanganan dokumen (.sig.json)
│   │   │   │   └── VerifyTab.svelte  # Tab 3: Verifikasi + Tamper Playground
│   │   │   ├── AvalancheMeter.svelte # Visualisasi Hamming distance 256-bit
│   │   │   ├── CryptoXRayPanel.svelte# Panel X-Ray real-time (e, r, s, Q, v == r)
│   │   │   ├── FileDrop.svelte       # Komponen drag & drop berkas
│   │   │   └── KeyIdenticon.svelte   # Generator avatar SVG simetris 5x5
│   │   ├── server/
│   │   │   ├── keystore.js           # Penyimpanan JSON dengan fallback in-memory serverless
│   │   │   └── seed-keys.js          # Seed kunci publik BAA & Panitia Seminar Nasional
│   │   ├── crypto.js                 # Modul kriptografi inti (Web Crypto API)
│   │   ├── keyDirectory.js           # Sinkronisasi hybrid /api/keys + localStorage
│   │   ├── session.svelte.js         # State reaktif sesi browser (Svelte 5 runes)
│   │   └── utils.js                  # Helper unduh berkas & pemformatan
│   └── routes/
│       ├── api/keys/+server.js       # Endpoint GET & POST direktori kunci publik
│       ├── +layout.svelte
│       └── +page.svelte              # Halaman utama DelSign
├── svelte.config.js                  # Konfigurasi adapter-auto / adapter-vercel
├── vite.config.js
└── package.json
```

---

## 5. Instalasi Lokal & Deployment ke Vercel

### Prasyarat
- **Node.js** versi 20.x atau 22.x+
- **npm** versi 10+

### Menjalankan Secara Lokal
```bash
# 1. Instal seluruh dependensi
npm install

# 2. (Opsional) Jalankan pengujian unit kriptografi
npm run test:crypto

# 3. Jalankan server pengembangan
npm run dev
```
Buka `http://localhost:5173` di browser modern (Chrome, Edge, Firefox, Safari).

### Build Produksi
```bash
npm run build
npm run preview
```

### Deploy ke Vercel
Proyek sudah dikonfigurasi dengan `@sveltejs/adapter-vercel` (otomatis aktif saat variabel lingkungan `VERCEL=1` terdeteksi di server build Vercel) dan `@sveltejs/adapter-auto` untuk kemudahan build lokal lintas OS:
1. Unggah repositori ini ke GitHub / GitLab / Bitbucket.
2. Buka [vercel.com/new](https://vercel.com/new) dan impor repositori **delsign**.
3. Vercel otomatis mendeteksi framework **SvelteKit** (`Build Command: npm run build`).
4. Klik **Deploy** — aplikasi langsung siap diakses melalui HTTPS (syarat wajib `window.crypto.subtle` di produksi).

---

## 6. Panduan 3 Skenario Pengujian Wajib

### Skenario 1 — Alur Normal (Dokumen Asli & Kunci Publik Resmi → `VALID`)
1. Buka **Tab 1 (Manajemen Kunci)**.
2. Isi Nama Penandatangan (mis. `Dr. Budi Hartono, M.T.`) dan Jabatan (`Dekan Fakultas Informatika`), lalu klik **Generate Pasangan Kunci ECDSA P-256**.
3. Unduh kunci privat (`.jwk` atau `.pem`) bila ingin menguji unggah file manual, lalu klik **Publikasikan ke Direktori Publik**. Pastikan entri muncul pada tabel direktori di bawah beserta `KeyIdenticon` dan `Fingerprint`.
4. Pindah ke **Tab 2 (Tandatangani)**:
   - Unggah dokumen apa pun (PDF, DOCX, PNG/JPG, atau TXT).
   - Klik **Gunakan Kunci Privat dari Sesi Tab 1** (atau unggah file Private Key `.jwk`/`.pem` yang diunduh tadi).
   - Klik **Hitung Hash & Tandatangani Dokumen**, lalu klik **Unduh Berkas Tanda Tangan (.sig.json)**.
5. Pindah ke **Tab 3 (Verifikasi)**:
   - Unggah dokumen asli pada langkah (1) dan berkas `.sig.json` pada langkah (2) (atau klik pintasan **Gunakan Dokumen & Tanda Tangan dari Tab 2**).
   - Pada langkah (3), buka dropdown **Direktori Publik** dan pilih `Dr. Budi Hartono, M.T.`.
   - Klik **Verifikasi Keaslian Dokumen**.
6. **Hasil yang Diharapkan**: Muncul banner hijau **`VALID: Dokumen Asli & Utuh`**, panel **Crypto X-Ray** menampilkan nilai nyata $e, r, s, Q(x,y)$, dan langkah akhir menunjukkan **`✓ v == r — koordinat cocok`** (`crypto.subtle.verify() ⟶ true`).

---

### Skenario 2 — Manipulasi Dokumen / Integritas Rusak (`TIDAK VALID` + Avalanche ~50%)
Ada dua cara menguji skenario ini:

**Cara A — Instan dengan Tamper Playground (di Memori Browser):**
1. Setelah mendapatkan status **VALID** pada Skenario 1 di **Tab 3**, klik tombol kuning **💥 Simulasi Ubah 1 Byte di Memori** di bawah kotak unggah dokumen.
2. Aplikasi membalik 1 bit pada 1 byte `ArrayBuffer` dokumen di memori dan langsung menjalankan ulang `verifyDocument()`.
3. **Hasil yang Diharapkan**:
   - Status berubah seketika menjadi banner merah **`TIDAK VALID: Dokumen Telah Dimodifikasi / Tanda Tangan Palsu`**.
   - Diagnosis menampilkan **"Integritas dokumen berubah"** (fingerprint kunci tetap cocok, tetapi hash dokumen berubah).
   - Komponen **Avalanche Meter** muncul dan menunjukkan **~50% bit berubah** (sekitar 115–140 dari 256 bit terbalik) beserta perbandingan karakter hex dan peta 256-bit, sedangkan di Crypto X-Ray terlihat **`✗ v ≠ r`**.

**Cara B — Modifikasi File Nyata:**
1. Buka dokumen `.txt` asli di editor teks, tambahkan **1 spasi** di akhir kalimat, lalu simpan sebagai file baru.
2. Unggah dokumen yang telah diubah tersebut ke langkah (1) di **Tab 3** menggunakan berkas `.sig.json` dan kunci publik yang sama, lalu klik **Verifikasi Keaslian Dokumen**.
3. **Hasil yang Diharapkan**: Sama seperti Cara A — ditolak dengan status **`TIDAK VALID`** dan perubahan bit ~50% pada **Avalanche Meter**.

---

### Skenario 3 — Pemalsuan Identitas / Kunci Publik Tidak Cocok (`TIDAK VALID`)
1. Penyerang (*Mallory*) membuka **Tab 1**, memasukkan nama palsu `Biro Administrasi Akademik (BAA)`, lalu klik **Generate Pasangan Kunci ECDSA P-256** (tanpa memiliki kunci privat resmi BAA yang terdaftar di direktori).
2. Di **Tab 2**, penyerang mengunggah sertifikat/transkrip palsu, memakai kunci privat miliknya sendiri, menandatangani dokumen, dan mengunduh berkas `.sig.json`.
3. Verifikator (*Bob*) membuka **Tab 3**:
   - Mengunggah dokumen dan berkas `.sig.json` dari penyerang.
   - Pada langkah (3), Bob memilih kunci publik resmi **`Biro Administrasi Akademik (BAA)`** dari dropdown **Direktori Publik** (perhatikan perbedaan visual `KeyIdenticon` dan `Fingerprint` antara yang diklaim di `.sig.json` dengan kunci resmi BAA!).
   - Klik **Verifikasi Keaslian Dokumen**.
4. **Hasil yang Diharapkan**:
   - Muncul banner merah **`TIDAK VALID: Dokumen Telah Dimodifikasi / Tanda Tangan Palsu`**.
   - Diagnosis secara akurat melaporkan **"Kunci publik tidak cocok (indikasi pemalsuan identitas)"**, membandingkan kedua `KeyIdenticon` dan `Fingerprint`, serta panel Crypto X-Ray membuktikan **`✗ v ≠ r`** (`crypto.subtle.verify() ⟶ false`).
