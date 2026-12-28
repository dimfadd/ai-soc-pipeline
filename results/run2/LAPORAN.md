# Laporan run2: evaluasi ulang prototipe SOC lima lapis

Dokumen ini merangkum rancangan, hasil, penyimpangan dari rencana, kegagalan, dan keterbatasan
pengukuran ulang (run2) prototipe SOC lima lapis (sensor Suricata, ekstraksi fitur, Redis Stream,
inferensi XGBoost dengan TreeSHAP, korelasi dan SOAR). Pengukuran ulang dilakukan karena run1
memiliki cacat metodologi yang membuat angkanya tidak sahih. Semua serangan hanya ditujukan ke
target 172.30.0.10 pada jaringan internal `lab`.

## 1. Ringkasan hasil

Model yang dibekukan adalah XGBoost dengan fitur flow saja (14 fitur), terpilih dari validasi
(macro-F1 0,9915). Pada data uji yang ditahan, ketiga kelas serangan terdeteksi dengan recall
100 persen, sedangkan FPR benign tingkat flow 6,03 persen (interval Wilson 95 persen 5,2 sampai
7,0 persen). Serangan evasion (slow scan dan slow brute dari IP bersih) juga terdeteksi 100 persen.
Pada jalur live, penilaian batch memangkas latensi pipa dari median 72,7 detik menjadi 13,0 detik
saat flood, dan auto-block berhasil 20 dari 20 kali. Angka-angka deteksi dihitung ulang penuh dari
data mentah dengan satu perintah.

## 2. Perbaikan atas cacat run1

Run1 (bukti `results/run1/review_replay.json`) memiliki enam masalah utama. Run2 menanganinya
sebagai berikut.

| Masalah run1 | Penanganan di run2 |
|---|---|
| Semua trafik dari satu IP berurutan tetap, model belajar "HTTP sesudah port scan = flood" | Trafik multi-sumber, 3 sampai 5 IP penyerang dan 1 sampai 3 IP benign per sesi, benign serentak dengan serangan, termasuk benign dari IP bekas penyerang dan sebaliknya, urutan serangan pertama divariasikan dan dicatat |
| Pemisahan latih/uji acak per flow, bocor | Pemisahan PER SESI, tidak pernah per flow, enam sesi latih dasar, dua validasi, tiga uji, ditambah lima sesi rantai |
| `metrics.py` memakai waktu proses untuk penetapan fase, membuang 7.013 dari 13.122 flow | Pelabelan memakai waktu MULAI flow dan ground truth per src_ip, 0 flow terbuang pada run2 |
| FPR dari 74 flow benign, MTTR celah skrip, auto-block diukur sekali | 2.755 flow benign uji, MTTD dan MTTR diukur 20 ulangan live dari keadaan bersih |
| Korelator menilai satu per satu, median latensi pipa sekitar 24 detik | Penilaian batch (`/score_batch`), diukur sebelum dan sesudah |
| Alert Kibana impor belakangan, bukan indeks live | Satu sesi dengan Elasticsearch hidup, korelator mengindeks langsung |

## 3. Data dan ground truth

Perekaman menghasilkan 17 sesi (lihat `sessions.jsonl`, `ground_truth.jsonl`) dalam lima batch:
A (6 sesi latih dasar), B (2 validasi dasar), C (3 uji dasar), D (1 evasion), E (5 sesi rantai
dalam-IP, yaitu 3 latih, 1 validasi, 1 uji). Ground truth ditetapkan per src_ip dan jendela waktu
aktivitas, bukan label global Redis. Pembangunan fitur (`build_report.json`) menghasilkan 232.460
flow berlabel dengan 0 flow tak terlabeli di dalam sesi. Setiap sesi di `sessions.jsonl`
menghasilkan lebih dari nol flow berlabel (diperiksa dengan assert yang menggagalkan build bila
tidak), sehingga tidak ada sesi yang hilang diam-diam.

Jumlah flow berlabel per pemisahan:

| Pemisahan | benign | port_scan | brute_force | http_flood |
|---|---|---|---|---|
| train | 6.548 | 28.783 | 2.135 | 93.793 |
| val | 1.833 | 7.129 | 732 | 27.293 |
| test | 2.755 | 10.534 | 912 | 48.960 |
| evasion | 755 | slow_scan 228 | slow_brute 70 | - |

## 4. Pemilihan dan pembekuan model

Bobot dilatih hanya pada pemisahan latih (batch A dan sesi latih E). Validasi (batch B dan sesi
validasi E) dipakai hanya untuk memilih set fitur dan threshold. Threshold ancaman ditetapkan dari
aturan kuantil FPR benign 5 persen pada validasi, dan aturan ini ditetapkan SEBELUM data uji
disentuh. Setelah batch E direkam, model dibekukan, baru data uji dinilai.

Perbandingan validasi (`val_comparison.json`), pemilihan berdasar macro-F1:

| Kandidat | fitur | macro-F1 val | FPR val | threshold |
|---|---|---|---|---|
| **xgb_flow (terpilih)** | 14 | **0,9915** | 0,0546 | **0,00047** |
| xgb_v1 | 19 | 0,9910 | 0,0502 | 0,00070 |
| xgb_v2 | 24 | 0,9912 | 0,0502 | 0,00053 |
| base_lr (logreg) | 24 | 0,9698 | 0,0502 | 0,36522 |

Model beku: XGBoost flow, sha256 `c747d0fab385acdf...`, dibekukan 2026-12-28T07:12:22Z (lihat
`frozen_model.json`). Baseline regresi logistik juga dibekukan (`baseline_lr.joblib`, threshold
0,36522) dan dinilai di data uji yang sama sebagai pembanding. Langkah metrik memverifikasi sha256
model terhadap `frozen_model.json` dan membatalkan perhitungan bila berbeda, sehingga pembekuan
benar-benar tetap. Pelatihan ulang hanya lewat opsi eksplisit `run2_train.py --repro` yang menulis
ke direktori terpisah.

Ambang 0,00047 adalah akibat aturan kuantil yang ditetapkan sebelum uji. Bila laporan ini atau
pembaca ingin melihat ambang lain, itu harus diperlakukan sebagai analisis sensitivitas setelah uji,
bukan hasil utama.

## 5. Hasil deteksi pada data uji

Jumlah flow uji 63.161, dengan 2.755 flow benign (target minimal 1.000 tercapai). Semua angka dari
model beku, skor direplikasi persis seperti layanan inferensi.

| Kelas | precision | recall | F1 | support |
|---|---|---|---|---|
| benign | 1,000 | 0,9397 | 0,9689 | 2.755 |
| port_scan | 0,9999 | 1,000 | 1,000 | 10.534 |
| brute_force | 0,9744 | 1,000 | 0,9870 | 912 |
| http_flood | 0,9971 | 1,000 | 0,9985 | 48.960 |

FPR benign tingkat flow 6,03 persen (166 dari 2.755), interval Wilson 95 persen 5,2 sampai 7,0 persen.
Recall deteksi (alert apa pun) ketiga kelas serangan 100 persen dengan akurasi kelas 100 persen.

Baseline regresi logistik beku pada uji yang sama memberi FPR lebih rendah 3,59 persen tetapi recall
http_flood 99,36 persen (melewatkan sebagian flood). XGBoost terpilih dari validasi dan tetap dipakai
sebagai hasil utama.

### 5.1 Sesi dasar dan sesi rantai

FPR benign pada sesi dasar 5,79 persen dan pada sesi rantai dalam-IP 7,03 persen. Recall serangan
tetap 100 persen pada kedua jenis sesi. Sesi rantai (benign lalu scan, scan lalu flood, dan
sebagainya dalam satu IP) sedikit menaikkan FPR benign, sesuai harapan bahwa benign sesudah serangan
pada IP yang sama lebih sulit.

### 5.2 FPR benign serentak atau sesudah serangan

| Himpunan benign | n | FP | FPR | Wilson 95 persen |
|---|---|---|---|---|
| semua benign uji | 2.755 | 166 | 0,0603 | 0,052 sampai 0,070 |
| serentak atau sesudah serangan | 2.748 | 166 | 0,0604 | 0,052 sampai 0,070 |
| sesudah serangan, IP sama | 459 | 39 | 0,0850 | 0,063 sampai 0,114 |

Pecahan benign sesudah serangan pada IP yang sama per jenis pendahulu: sesudah brute_force 11,1
persen (25 dari 225), sesudah http_flood 8,2 persen (7 dari 85), sesudah port_scan 4,7 persen (7 dari
149). Benign pada IP yang baru saja melakukan brute force paling sering salah ditandai.

## 6. Serangan evasion

Dari model beku, slow scan (228 flow) terdeteksi 100 persen sebagai port_scan dan slow brute (70
flow) terdeteksi 100 persen sebagai brute_force. Keduanya memenuhi target minimal 50 flow per varian.
Model tetap menangkap varian lambat dari IP bersih tanpa riwayat serangan sebelumnya.

## 7. Metrik per aktivitas ground truth

Karena flow dalam satu serangan berkorelasi, interval Wilson per flow terlalu sempit. Di sini unit
analisis adalah satu aktivitas serangan. Pada uji, seluruh 18 aktivitas serangan (7 port_scan, 5
brute_force, 6 http_flood) terdeteksi, masing-masing sudah memicu alert pada flow pertamanya, dengan
median waktu dari awal aktivitas ke flow alert pertama sekitar 0,9 sampai 1,0 detik.

Untuk benign, dari 16 aktivitas benign uji, ke-16 memiliki minimal satu flow false positive. Namun
dengan menerapkan kebijakan SOAR secara luring (blok menuntut threat_score minimal 0,9 dan minimal 3
alert dalam 60 detik), tidak ada satu pun aktivitas benign yang akan diblokir. Alert di bawah syarat
blokir tidak semuanya sekadar dicatat, karena `soar/app.py` menaikkan alert pertama tiap IP dalam 60
detik ke analis. Proyeksi luring (`analysis/beban_analis.py`) memberi 37 alert palsu yang naik ke
analis dan 129 yang hanya dicatat selama 0,36 jam sesi uji, setara sekitar 103 per jam (koreksi
tinjauan orchestrator). Replay menegaskan hal ini: 459 flow benign
sesudah serangan pada IP sama menghasilkan 39 alert tetapi 0 flow berskor minimal 0,9, dan 2.263 flow
benign dari IP bersih menghasilkan 125 alert tetapi 0 flow berskor minimal 0,9. Proyeksi ini luring,
angka blok resmi berasal dari lari live pada bagian 9.

## 8. Deteksi tanpa riwayat

Model flow saja tidak bergantung pada riwayat jendela, sehingga serangan tetap terdeteksi walau
riwayat minim atau nol. Pada data uji, 12 flow awal tiap IP penyerang (riwayat minim) seluruhnya
menghasilkan alert dengan skor minimal 0,9 (port_scan 84 flow, http_flood 72, brute_force 60), dan
flow dengan riwayat 600 detik nol pun seluruhnya menghasilkan alert skor minimal 0,9. Ini membantah
cacat run1 yang membuat model mengira serangan sama dengan riwayat kosong.

## 9. Pengukuran operasional live

Pengukuran live dijalankan berurutan, tidak pernah bersamaan, agar latensi tidak saling mengganggu.
Metrik deteksi di atas dihitung luring dari model beku pada sesi uji yang ditahan untuk menghindari
kerancuan antrean korelator, sedangkan bagian ini mengukur jalur live sebenarnya.

### 9.1 Latensi pipa dan inferensi

Kedua lari memakai beban identik (dua http_flood, satu port scan 1-2048, satu benign) dan ditunggu
sampai antrean korelator kosong, bukan drain tetap, sehingga setara. Lari lama yang terpotong drain
15 detik disimpan sebagai `live_latency_*_terpotong.jsonl`.

| Mode | flow masuk | dinilai | sisa antrean | throughput | pipeline med | pipeline p95 | inferensi/flow | inferensi/batch |
|---|---|---|---|---|---|---|---|---|
| per flow (off) | 26.965 | 26.965 | 0 | 151,2/s | 72,7 s | 99,2 s | 1,92 ms | 1,92 ms (batch 1) |
| batch (on) | 26.854 | 26.854 | 0 | 339,9/s | 13,0 s | 21,3 s | 0,018 ms | 3,5 ms (batch 200) |

Penilaian batch menaikkan throughput 2,25 kali dan menurunkan median latensi pipa sekitar 5,6 kali.
Inferensi model sendiri sangat ringan pada kedua mode. Latensi pipa tetap sekitar 13 detik pada mode
batch karena, saat flood, flow masuk lebih cepat daripada yang dapat dikuras satu korelator pada VM
4 GB. Ini keterbatasan sumber daya, bukan biaya inferensi.

### 9.2 Respons SOAR, MTTD dan MTTR per kelas

MTTD diukur dari flow.start serangan pertama ke alert pertama. MTTR diukur dari alert pertama ke
aturan iptables aktif di enforcer, dan ini adalah waktu respons otomatis di lab, belum mencakup
pemulihan layanan. Verifikasi iptables lewat kontainer enforcer karena target tidak punya biner
iptables. Semua 20 ulangan berhasil memblokir.

| Kelas | n | blok sukses | MTTD median (rentang) | MTTR median (rentang) | jeda publikasi Suricata median |
|---|---|---|---|---|---|
| port_scan | 10 | 10 | 2,02 s (1,50 sampai 2,47) | 0,13 s (0,04 sampai 0,20) | 3,98 s |
| brute_force | 5 | 5 | 4,98 s (3,56 sampai 6,50) | 14,97 s (13,83 sampai 16,97) | 21,32 s |
| http_flood | 5 | 5 | 2,04 s (1,65 sampai 2,36) | 0,22 s (0,19 sampai 0,28) | 4,26 s |

Penegakan iptables sendiri selalu 0,02 sampai 0,20 detik. MTTR besar pada brute_force bukan karena
penegakan lambat, melainkan karena Suricata menerbitkan catatan flow saat koneksi tutup. Ketiga belas
koneksi gelombang pertama dibuka dalam sekitar 0,5 detik tetapi baru tutup sekitar 18 detik kemudian,
dan kebijakan menuntut tiga alert dalam 60 detik, sehingga blok baru aktif sekitar 20 detik.

Hubungan antara durasi serangan dan waktu blok berbeda per kelas:

| Kelas | durasi serangan median | waktu blok sejak awal serangan | serangan selesai sebelum blok |
|---|---|---|---|
| port_scan | 0,038 s | 2,15 s | 10 dari 10 |
| brute_force | 18,3 s | 20,4 s | 5 dari 5 (gelombang pertama) |
| http_flood | 37,9 s | 2,25 s | 0 dari 5 |

Port scan selesai dalam sekitar 38 milidetik, jauh sebelum blok aktif, sehingga blok tidak
menghentikan scan itu melainkan mencegah aktivitas lanjutan dari IP tersebut. Pada brute_force,
gelombang koneksi pertama lolos, lalu percobaan akun berikutnya terhenti, dan tidak ada flow baru
sesudah blok pada kelima ulangan. Pada http_flood, blok aktif pada sekitar 2,25 detik saat flood
masih berjalan. Setelah blok, masih tercatat 29 sampai 35 flow per ulangan selama sekitar 35 detik.
Berkas `scored.jsonl` tidak menyimpan hitungan paket, sehingga yang dilaporkan adalah jumlah dan
laju. Laju flood turun dari sekitar 350 sampai 450 flow per detik sebelum blok menjadi sekitar 0,8
sampai 1,0 flow per detik sesudah blok, yaitu pemangkasan laju efektif sekitar 99,8 persen. Asal sisa
flow itu tidak dapat dipastikan karena jumlah paket balasan tidak disimpan (koreksi tinjauan
orchestrator).

### 9.3 Uji fungsi SOAR

Uji berikut memakai alert buatan ke webhook SOAR, jadi ini uji fungsi, bukan serangan nyata.
Serangan dari IP whitelist menghasilkan `suppressed_whitelist`. Alert dengan kurang dari tiga alert
dalam 60 detik menghasilkan `escalate`. Persetujuan analis menghasilkan `block` dan rollback
menghasilkan `unblock`. Persetujuan dan rollback dijalankan oleh skrip uji, bukan analis manusia.
Semua perubahan iptables terverifikasi lewat enforcer.

Keterbatasan rate limit. Uji rate limit menargetkan maksimal 5 blok per menit, tetapi lari terakhir
memblokir 6 IP. Penyebabnya kunci `rate:{menit}` di `soar/app.py` memakai jendela menit kalender,
dan uji melewati pergantian menit, sehingga sampai 10 blok dapat terjadi dalam 60 detik yang
melintasi dua menit kalender. Ini dilaporkan sebagai keterbatasan. Kode tidak diubah pada run2.

## 10. SIEM

Satu sesi dijalankan dengan Elasticsearch hidup dan korelator mengindeks langsung, bukan impor
belakangan. Status cluster hijau. Indeks `aisoc-alerts` berisi 1.176 dokumen dan `aisoc-flows`
berisi 67 dokumen (lihat `siem_counts.json` dan `siem_alerts_sample.json`). Port diikat ke
127.0.0.1. Kibana tidak diverifikasi pada run2 karena `siem_kibana_status.json` kosong, jadi tidak
ada klaim Kibana untuk run2.

## 11. Penyimpangan dari rencana

Rincian lengkap ada di `results/run2/deviations-run2.md`. Ringkasnya:

1. Metrik deteksi dihitung luring dari model beku pada sesi uji yang ditahan, bukan dari jalur live,
   untuk menghindari kerancuan antrean dan memungkinkan hitung ulang satu perintah. Jalur live tetap
   dipakai untuk latensi dan SOAR.
2. Pelatihan dijalankan di Python Windows karena paket latih tidak ada di WSL. Model JSON lintas versi
   xgboost 3.3 saat latih ke 2.1 saat inferensi kontainer, kompatibel seperti run1.
3. Pemilihan model dan threshold hanya dari validasi. Baseline regresi logistik dilaporkan sebagai
   pembanding dan tidak mengungguli XGBoost di validasi.
4. Bug pada `run2_build.py` yang melewatkan batch E ditemukan dan diperbaiki sebelum pembekuan,
   ditambah assert agar tidak ada sesi hilang.
5. Bug split batch E (sesi rantai bersplit "mixed") ditemukan saat verifikasi dan diperbaiki, data
   terlanjur dipatch dari plan.json (cadangan `*.pre_splitfix.bak`).
6. Prosedur latensi diubah dari drain tetap menjadi tunggu antrean kosong dengan beban setara, dan
   respons diperluas menjadi per kelas (port_scan 10 ulangan, brute_force dan http_flood 5 ulangan),
   masing-masing menyimpan scored flow mentah di `response_reps/`.

## 12. Keterbatasan

1. Latensi pipa pada mode batch masih sekitar 13 detik saat flood pada VM 4 GB karena keterbatasan
   sumber daya satu korelator, bukan biaya inferensi.
2. FPR benign tingkat flow 6 persen berarti pada tingkat aktivitas setiap sesi benign memicu minimal
   satu alert, walau tidak sampai diblokir. Pada operasi nyata ini perlu penyetelan agar analis tidak
   kebanjiran alert.
3. MTTR brute_force dibatasi oleh waktu Suricata menerbitkan flow saat koneksi tutup, bukan oleh
   kecepatan penegakan.
4. Rate limit memakai jendela menit kalender sehingga dapat melebihi batas saat melintasi menit.
5. Persetujuan analis dan rollback diuji dengan skrip, bukan analis manusia.
6. Uji whitelist dan eskalasi memakai alert buatan ke webhook, bukan serangan jaringan nyata.
7. Kibana tidak diverifikasi pada run2.

## 13. Cara menghitung ulang

Seluruh metrik deteksi dapat dihitung ulang dari data mentah dengan satu perintah, deterministik
(seed tetap). Dari dalam proyek:

```
python analysis/metrics.py
```

Perintah ini membangun fitur berlabel, melewati pelatihan bila model sudah beku dan memverifikasi
sha256-nya, menghitung metrik uji dan per aktivitas, menjalankan replay, serta meringkas latensi.
Cek reproduksi model lewat `python analysis/run2_train.py --repro`. Angka operasional SOAR dan SIEM
diukur live dan dibaca dari berkasnya.

## 14. Berkas hasil

Di `results/run2/`: data mentah `*_eve_flow.jsonl`, `ground_truth.jsonl`, `sessions.jsonl`,
`plan.json`, fitur `features.jsonl`, laporan build `build_report.json`, perbandingan validasi
`val_comparison.json`, model beku `frozen_model.json` (bobot di `models/run2/` dan `models/v2/`),
metrik `metrics.json`, replay `replay_review.json`, latensi `latency_summary.json` dan
`live_latency_{off,on}.jsonl` plus `*_meta.json` dan `*_terpotong.jsonl`, respons SOAR
`soar_response.json` dengan `response_reps/` dan `soar_audit.jsonl` serta `soar_enforcer.jsonl`,
bukti SIEM `siem_counts.json` dan `siem_alerts_sample.json`, dan catatan penyimpangan
`deviations-run2.md`.
