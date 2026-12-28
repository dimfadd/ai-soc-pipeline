# Naskah video demo (sekitar 8 menit)

Rekam layar dengan OBS pada resolusi 1080p. Jangan membuka berkas `.env` saat merekam karena isinya token lab.

## Persiapan sebelum merekam

1. Buka PowerShell di folder proyek, lalu masuk ke Ubuntu.

```powershell
wsl.exe -d Ubuntu-24.04 -u root
```

2. Nyalakan Kibana. Skrip menampilkan jumlah alert (seharusnya 1.176) dan alamat Kibana.

```sh
sh scripts/siem_full.sh
```

3. Di Kibana, buka Discover, pilih data view `aisoc-alerts-v`, lalu atur waktu ke 28 Desember 2026 pukul 14.43 sampai 14.48 WIB.
4. Setelah bagian SIEM direkam, matikan Kibana sebelum menjalankan demo serangan supaya memori cukup. Jangan memakai `down -v` karena data alert akan terhapus.

```sh
docker compose -f compose.yml -f compose.siem.yml stop elasticsearch kibana
```

## Alur rekaman

| Waktu | Pembicara | Yang ditampilkan | Isi pembicaraan |
|---|---|---|---|
| 0.00 sampai 0.45 | Dimas | Halaman pertama paper | Perkenalan anggota, judul, dan masalah. Analis SOC menerima terlalu banyak alert, sedangkan blokir otomatis yang salah dapat memutus pengguna sah. |
| 0.45 sampai 2.00 | Dimas | Gambar 1 | Jalankan penjelasan dari Suricata, Redis, XGBoost dan SHAP, Elasticsearch, sampai SOAR. Sebutkan bahwa lab tidak punya jalur ke internet. |
| 2.00 sampai 3.15 | Husnul | Tabel II dan Tabel III | Data dibagi per sesi dan model dibekukan sebelum diuji. Seluruh flow serangan terdeteksi, dan FPR sebesar 6,03%. |
| 3.15 sampai 4.30 | Husnul | Kibana Discover | Buka satu alert. Tunjukkan skor, kelas, teknik MITRE ATT&CK, fitur SHAP, dan alamat sumber yang disamarkan. |
| 4.30 sampai 6.15 | Dimas | Terminal | Jalankan demo di bawah tabel ini. Jelaskan keputusan SOAR, catatan enforcer, dan aturan iptables yang muncul. |
| 6.15 sampai 7.15 | Husnul | `soar/policy.json`, lalu Tabel IV | Jelaskan syarat skor 0,9 dan tiga alert, whitelist, eskalasi ke analis, serta pelepasan blokir. Bandingkan hasil ketiga serangan. |
| 7.15 sampai 8.00 | Dimas | Bagian Keterbatasan | Lalu lintas masih buatan, FPR menambah beban analis, dan brute force baru berhenti setelah gelombang pertama. Tutup dengan rencana lanjutan. |

Perintah untuk menit 4.30 berjalan sekitar satu menit.

```sh
sh scripts/enforce_demo.sh
```

Kalau waktunya cukup, tunjukkan juga pelepasan blokir otomatis.

```sh
sh tests/uji_ttl_enforcer.sh
```

Setelah selesai, hentikan kontainer.

```sh
docker compose stop
```

Unggah video sebagai unlisted, lalu masukkan tautannya ke bagian Lampiran Tautan Artefak di paper.
