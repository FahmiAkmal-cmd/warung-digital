# Warung Digital - Sistem Restoran (Secure Containerized Application)

Aplikasi web sederhana (Python + Flask + SQLite) untuk mengelola **menu** dan **pesanan** restoran.
Dikemas dalam Docker dan dilengkapi security hardening.

## Fitur
- Dashboard ringkasan (jumlah menu, pesanan, pendapatan)
- CRUD Menu (lihat, tambah, ubah, hapus)
- CRUD Pesanan (lihat, buat, ubah status, hapus)
- Login + RBAC: **admin** (CRUD penuh) dan **user** (read-only)

## Struktur
```
project/
├── app.py
├── requirements.txt
├── Dockerfile
├── .dockerignore
├── .env.example
├── templates/
├── static/
└── screenshots/
```

## Cara menjalankan (Docker Desktop)

1. Salin file environment lalu isi nilainya (jangan commit `.env`):
   ```bash
   cp .env.example .env      # Windows PowerShell: copy .env.example .env
   ```
2. Build image:
   ```bash
   docker build -t warung-digital .
   ```
3. Jalankan container (data SQLite disimpan di volume `resto-data`):
   ```bash
   docker run -d --name warung -p 5000:5000 --env-file .env -v resto-data:/data warung-digital
   ```
4. Buka http://localhost:5000
   - Username `admin` / password = isi `ADMIN_PASSWORD` di `.env`
   - Username `user` / password = isi `USER_PASSWORD` di `.env`

Perintah bukti (untuk screenshot): `docker images`, `docker ps`, `docker exec warung whoami` (hasil: `appuser`).

## Menjalankan tanpa Docker (opsional)
```bash
pip install -r requirements.txt
# set env var SECRET_KEY, ADMIN_PASSWORD, USER_PASSWORD lalu:
python app.py
```

## Alur
`Source Code -> Dockerfile -> Docker Image -> Docker Container -> Web Application`

## Security Audit Matrix

| No | Asset | Threat | Vulnerability | Risk | Security Control | Status |
|----|-------|--------|---------------|------|------------------|--------|
| 1 | User account | Credential theft / brute force | Password lemah, disimpan plaintext | High | Password di-hash (Werkzeug), password dari env var, login dicatat di log | Fixed |
| 2 | Database | Unauthorized access | Tidak ada authorization | High | RBAC admin/user, query parameterized (anti SQL injection) | Fixed |
| 3 | Source code | Secret leakage | Password / SECRET_KEY hard-code | High | Environment variable, `.env` di `.gitignore` & `.dockerignore` | Fixed |
| 4 | Container | Privilege escalation | Container berjalan sebagai root | Medium | `USER appuser` (non-root), image `python:3.12-slim` | Fixed |
| 5 | Web form / API | Unauthorized operation (CSRF) | Aksi POST tanpa verifikasi | High | CSRF token + decorator `admin_required` | Fixed |
| 6 | Session | Session hijacking / clickjacking | Cookie & header default | Medium | Cookie HttpOnly + SameSite, header CSP, X-Frame-Options, nosniff | Fixed |

## Pengujian Keamanan

| Test | Skenario | Hasil yang diharapkan |
|------|----------|-----------------------|
| 1 | Login admin dengan username & password benar | Login berhasil, masuk dashboard |
| 2 | Username benar, password salah | Login ditolak, muncul pesan error |
| 3 | Login sebagai `user`, buka `/admin` | **ACCESS DENIED** (HTTP 403) |
| 4 | `grep -rniE "password\s*=" app.py` dan cek isi `.env` tidak ada di repo/image | Tidak ada credential di source code |
| 5 | `docker exec warung whoami` | `appuser` (bukan root) |
| 6 | (bonus) POST tanpa token CSRF | HTTP 400 |

Log keamanan bisa dilihat dengan `docker logs warung` (LOGIN OK, LOGIN FAILED, ACCESS DENIED, CSRF FAIL).

## Zero Trust Mini Analysis
Setiap request diperlakukan tidak tepercaya sampai diverifikasi:
`User -> Authentication (login) -> Authorization (RBAC) -> Least Privilege -> Application -> Database`

- **Authentication**: semua halaman (kecuali login) butuh sesi login valid.
- **Authorization**: tiap route dicek rolenya (`admin_required`), bukan hanya disembunyikan di UI.
- **Least privilege**: `user` hanya read; container jalan sebagai non-root.
- **Verification**: input divalidasi di server, CSRF token diverifikasi tiap POST.
- **Monitoring/logging**: login berhasil/gagal, akses ditolak, dan perubahan data dicatat.

## Catatan batasan
Sesuai ketentuan tugas, ini bukan sistem tingkat production (belum ada HTTPS, MFA, rate limiting).
Itu bisa jadi bahan "pengembangan selanjutnya" di BAB 7 laporan.
