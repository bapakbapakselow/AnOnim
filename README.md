# AnOnim

Aplikasi chat web real-time bergaya IRC dengan fitur:
- Validasi nickname unik & anti-bot mandiri (Honeypot, Math Challenge, IP & Message Rate Limiter)
- Channel default `#global` serta pembuatan channel publik & privat ber-password (`/j #channel [password]`)
- Private chat 1-on-1 terenkripsi End-to-End (E2EE via Web Crypto API) dengan tombol tutup tab (`×`) senyap
- Verifikasi kunci E2EE lewat sidik jari (`/fp` di tab PM) dan peringatan jika kunci lawan bicara berubah
- Sambung ulang otomatis: sesi ditahan 2 menit saat koneksi putus, tab PM tetap hidup
- Riwayat 50 pesan teks terakhir per channel ditampilkan saat masuk (hilang saat channel kosong)
- Password channel disimpan sebagai hash (scrypt), bukan plaintext
- Kirim gambar maksimal 2 MB lewat tombol ikon gambar di sebelah kanan input teks
- Perintah `/nick NamaBaru`, `/me aksi`, sorotan & notifikasi suara `@mention`, serta kedip merah pada tab dengan pesan baru
- Tema Klasik Putih-Abu & Dark Mode, responsive untuk desktop dan ponsel
- Siap deploy ke Render (`process.env.PORT`)

## Cara Menjalankan di Lokal
```bash
npm install
npm start
```
Buka `http://localhost:3000` di browser.
