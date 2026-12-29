# Sistem Keamanan Siber Berbasis AI (End to End)

Prototipe SOC lima lapisan yang memantau lalu lintas jaringan, menilai ancaman
dengan model pembelajaran mesin yang dapat dijelaskan, memetakan alert ke MITRE
ATT&CK, lalu menjalankan respons bertingkat. Blokir otomatis hanya berlaku untuk skor
tinggi yang berulang, sedangkan alert lain diputuskan oleh analis. Seluruh pengujian berlangsung di jaringan lab yang terisolasi.

Disusun oleh Dimas Fadilah Permana R dan Husnul Khotimah, S2 Informatika PJJ,
Universitas Amikom Yogyakarta. Papernya ada di folder `paper/`.
Video demo: https://youtu.be/EFVzu8IKiQ0

## Arsitektur

| Lapisan | Komponen | Peran |
|---|---|---|
| 1 Pengumpulan | Suricata (`sensor`) | Menangkap flow jaringan dari lalu lintas target |
| 2 Pra-pemrosesan | `pipeline/ingest.py`, `features.py` | Menormalkan event flow dan menghitung fitur jendela waktu, dialirkan lewat Redis Stream |
| 3 Inferensi | FastAPI + XGBoost (`inference/app.py`) | Memberi skor ancaman multikelas dan fitur kontributor utama lewat TreeSHAP |
| 4 Korelasi dan SIEM | `pipeline/correlate.py`, Elasticsearch, Kibana | Membentuk alert berskema tetap, memetakan ke MITRE ATT&CK, mengindeks |
| 5 Respons (SOAR) | `soar/app.py`, `soar/enforcer.py` | Playbook bertingkat: catat, eskalasi ke analis, atau blokir IP, dengan whitelist dan rollback |

Dua jaringan Docker yang terpisah dipakai. Jaringan `lab` berisi target dan
penghasil serangan, tertutup dari internet. Jaringan `control` menghubungkan
layanan SOC. Hanya kontainer `enforcer` yang boleh mengubah firewall target, dan
ia menerima perintah lewat berkas antrean bersama, bukan jaringan.

## Prasyarat

- Docker Engine dan Docker Compose
- Python 3.12 dengan pandas, scikit-learn, dan xgboost untuk pelatihan luring
- Dataset UNSW-NB15 (dua berkas CSV) di folder `../dataset` untuk tolok ukur luring

## Cara menjalankan (run2, rancangan sah secara metodologis)

Salin `.env.example` menjadi `.env`, lalu isi `SOAR_TOKEN`, `PSEUDONYM_KEY`, dan
`LAB_SSH_PASSWORD` dengan nilai acak. Semua perintah di laptop ber-RAM kecil
dijalankan di dalam WSL (lihat catatan lingkungan di bawah).

Rancangan run2 memisahkan dua hal supaya hasilnya sah:

- Metrik DETEKSI dihitung luring dari model beku atas sesi uji yang ditahan, bukan
  dari jalur live yang latensinya terpengaruh antrean. Ground truth ditetapkan per
  flow berdasar IP sumber dan waktu mulai flow (bukan label global Redis, bukan waktu
  proses). Angka dapat dihitung ulang dengan satu perintah.
- Angka OPERASIONAL (latensi, respons SOAR, SIEM) diukur live dan tidak pernah dua
  pengukuran berjalan bersamaan.

```sh
# 1) Rencana sesi reproducible (seed tercatat) -> results/run2/plan.json
python analysis/run2_plan.py

# 2) Tangkap data per batch (tiap batch: nyala -> jalan -> ekspor -> matikan).
#    Lalu lintas multi-sumber: 3 IP benign + 3 IP penyerang serentak, peran dirotasi.
python3 scripts/run2_capture.py A    # train (6 sesi)
python3 scripts/run2_capture.py B    # validasi (2 sesi)
python3 scripts/run2_capture.py C    # uji (3 sesi)
python3 scripts/run2_capture.py D    # evasion (IP bersih: slow scan + slow brute)
python3 scripts/run2_capture.py E    # sesi berantai (3 train, 1 validasi, 1 uji)

# 3) Hitung ulang SEMUA angka turunan dengan satu perintah
#    (bangun fitur -> latih+pilih di validasi+bekukan -> metrik uji -> replay -> latensi)
python analysis/metrics.py

# 4) Pengukuran operasional live (berurutan, tidak bersamaan)
python3 scripts/run2_live.py latency off   # correlator per-flow (pembanding "sebelum")
python3 scripts/run2_live.py latency on    # correlator skor-batch ("sesudah")
python3 scripts/run2_live.py response      # 20 ulangan (10 scan, 5 brute, 5 flood) + whitelist/eskalasi/rollback
python3 scripts/run2_live.py siem          # Elasticsearch hidup, correlator indeks langsung
```

Demo singkat dari serangan sampai aturan blokir aktif (sekitar satu menit):

```sh
sh scripts/enforce_demo.sh
docker compose stop
```

Uji pelepasan blokir otomatis, memakai iptables di kontainer tanpa jaringan:

```sh
sh tests/uji_ttl_enforcer.sh
```

Perbaikan pelepasan blokir di `soar/enforcer.py` dibuat setelah pengukuran run2.
Versi saat pengukuran disimpan di `results/run2/bukti/enforcer_saat_pengukuran.py`.

Berkas `results/run2/features.jsonl` (sekitar 170 MB) tidak disertakan dalam repositori
dan dibuat ulang oleh `analysis/metrics.py`.

Hasil, model beku beserta seed, dan laporan ringkas ada di `results/run2/`
(`LAPORAN.md`). Hasil putaran pertama diarsipkan di `results/run1/`.

Tolok ukur luring pada UNSW-NB15 (opsional) dijalankan terpisah:

```sh
python training/train_unsw.py
```

### Catatan lingkungan (WSL2 ber-RAM kecil)

VM WSL mati saat idle sehingga seluruh kontainer berhenti bersamaan. Tahan satu sesi
WSL tetap hidup selama percobaan, lalu jalankan skrip run2 di dalam WSL:

```sh
# jaga VM tetap hidup (latar belakang) selama percobaan
wsl.exe -d Ubuntu-24.04 -u root -- sh -c 'sleep 36000' &
# jalankan skrip run2 di dalam WSL dari folder proyek
MSYS_NO_PATHCONV=1 wsl.exe -d Ubuntu-24.04 -u root \
  --cd "<path Windows proyek>" -- python3 scripts/run2_capture.py A
```

## Struktur folder

```
pipeline/     ingestion, rekayasa fitur, korelasi dan pemetaan MITRE
inference/    layanan skor dan penjelasan
soar/         playbook respons, penegak firewall, kebijakan
sensor/       konfigurasi Suricata
lab/          penghasil lalu lintas normal, serangan, dan evasion
training/     pelatihan model langsung dan tolok ukur UNSW-NB15
analysis/     penghitung metrik, tinjauan ulang, dan pembuat gambar
paper/        naskah paper (docx dan pdf)
tests/        uji pelepasan blokir otomatis
scripts/      orkestrasi pengumpulan dan evaluasi
docker/       Dockerfile berlapis dan skrip target
results/      berkas bukti dan metrik hasil pengujian
```

## Keamanan dan etika

Alamat IP sumber dipseudonimkan dengan HMAC sebelum masuk ke alert dan indeks, sejalan
dengan prinsip minimalisasi data pada UU Pelindungan Data Pribadi Nomor 27 Tahun
2022. Log kerja di folder state dan `results/` tetap memuat alamat
asli dari jaringan lab privat. Keputusan pemblokiran otomatis dibatasi oleh ambang skor, jumlah alert, laju
maksimum, dan daftar putih, serta dapat ditinjau dan dibatalkan oleh analis. Semua
serangan hanya dijalankan terhadap target milik sendiri di jaringan lab yang
terisolasi dan tidak boleh dipakai di luar lingkungan ini.
