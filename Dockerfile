# 1. FROM: image dasar yang minimal (slim), bukan image penuh
FROM python:3.12-slim

# Jangan buat file .pyc & log langsung keluar (tanpa buffer)
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DB_PATH=/data/restaurant.db

# 2. WORKDIR: folder kerja di dalam container
WORKDIR /app

# Buat user non-root + folder data untuk SQLite
RUN useradd --system --no-create-home --shell /usr/sbin/nologin appuser \
    && mkdir /data \
    && chown appuser:appuser /data

# 3. COPY + 4. RUN: install dependency dulu (memanfaatkan layer cache)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Salin source code (file yang tidak perlu sudah dikecualikan lewat .dockerignore)
COPY --chown=appuser:appuser . .

# Jalankan sebagai non-root (least privilege)
USER appuser

# 5. EXPOSE: dokumentasi port aplikasi
EXPOSE 5000

# 6. CMD: perintah saat container start (gunicorn, bukan dev server Flask)
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "2", "app:app"]
