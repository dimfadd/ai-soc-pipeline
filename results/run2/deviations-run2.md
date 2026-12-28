# Penyimpangan & koreksi rancangan run2 (untuk LAPORAN.md)

## Tinjauan induk (6 koreksi) - status penerapan
1. SERANGAN BERANTAI. Ditambah batch E: 5 sesi rantai dalam-IP (3 train, 1 val, 1 test).
   Tiap IP penyerang menjalankan rantai: benign->scan, scan->flood, scan->brute,
   flood->scan, brute->flood; sebagian ditutup benign. Menguji langsung bug run1
   (riwayat scan memengaruhi kelas flood) dan mencegah model belajar "serangan=riwayat
   kosong". Metrik sesi berantai dilaporkan terpisah (metrics.json: uji_sesi_berantai).
   APPLIED di analysis/run2_plan.py (make_chain_session).
2. Benign-sesudah-serangan di TEST kini mencakup ketiga pendahulu (scan/brute/flood),
   dikendalikan via cont_after per sesi test; FPR dipecah per pendahulu
   (metrics.json: fpr_benign.sesudah_serangan_IP_sama_per_pendahulu). APPLIED.
3. run2_replay.py kini per-split dengan TEST sebagai hasil utama; penamaan jujur
   "riwayat_minim (N flow awal)" + irisan "riwayat_nol (flows_600s<=1)". APPLIED.
4. MTTD pakai flow.start (bukan t_eve). flow_start ditambah ke scored.jsonl via
   pipeline/correlate.py; jeda penerbitan Suricata dilaporkan terpisah
   (soar_response.json: jeda_penerbitan_suricata_s). APPLIED.
5. cmd_response diperbaiki: (a) berkas log TIDAK dihapus antar-ulangan (hindari tulis ke
   inode terhapus); hasil disaring berdasar waktu mulai ulangan. (b) ingest+correlator+
   enforcer dibuat ulang tiap ulangan agar riwayat jendela per-IP dan himpunan `active`
   enforcer benar-benar bersih (hindari lewat diam-diam saat IP dipakai lagi). APPLIED.
6. Uji whitelist & eskalasi memakai alert BUATAN ke webhook; LAPORAN akan menyebutnya
   sebagai uji fungsi, bukan serangan nyata. (soar_response.json memberi catatan.)

## Penyimpangan lain dari rencana awal (untuk dicatat di LAPORAN)
- Metrik DETEKSI dihitung LURING dari model beku atas sesi uji yang ditahan, bukan dari
  jalur live. Alasan: menghindari kerancuan antrean correlator (temuan #3/#5 run1) dan
  memungkinkan hitung ulang satu perintah. Jalur live tetap dipakai untuk latensi & SOAR.
- Pelatihan dijalankan di Python Windows (paket latih tak ada di WSL). Model .json lintas
  xgboost 3.3 (latih) -> 2.1 (inferensi kontainer), kompatibel seperti run1.
- Pemilihan model & threshold HANYA dari validasi. Baseline regresi logistik dilaporkan
  sebagai pembanding; bila mengungguli XGBoost di validasi, dicatat.

## Batch A
Tidak diulang (sesuai arahan). Ditangkap dengan run2_capture.py & plan versi awal (sesi A
identik secara deterministik). Datanya dibaca dari sessions.jsonl/ground_truth.jsonl aktual,
jadi regenerasi plan.json untuk B/C/D/E tidak memengaruhi A. GT batch A tidak punya field
"after" (hanya train; pecahan per-pendahulu hanya untuk test).

## Tinjauan kode run2 (orchestrator, sebelum beku) - 4 perbaikan, SEMUA APPLIED
1. BUG build melewatkan batch E. analysis/run2_build.py dulu hanya membaca ("A","B","C","D"),
   jadi 3 sesi latih + 1 val + 1 uji berantai HILANG tanpa error padahal meta.json
   menyatakan train = A + sesi latih E. Diperbaiki: batch diambil dari plan.json (A..E);
   tiap berkas {batch}_eve_flow.jsonl di-assert ada; di-assert pula tidak ada sesi di
   sessions.jsonl dengan NOL flow berlabel. build_report.json kini memuat
   flow_berlabel_per_sesi (split, kind, jumlah, rincian per kelas).
2. Beku benar-benar beku. analysis/metrics.py dulu memanggil run2_train tiap jalan sehingga
   model + frozen_at tertimpa. Sekarang: build+train dijalankan SEKALI; bila model beku +
   frozen_model.json sudah ada, langkah latih DILEWATI (pakai --refreeze untuk paksa).
   run2_metrics memverifikasi sha256 model.json (dan baseline joblib) terhadap
   frozen_model.json dan MEMBATALKAN metrik bila beda. Cek reproduksi lewat opsi eksplisit
   `python analysis/run2_train.py --repro` yang menulis ke models/run2_repro/ (tidak
   menyentuh model beku) lalu membandingkan sha256 (hasil di results/run2/repro_check.json).
3. Baseline logreg ikut dibekukan (baseline_lr.joblib + threshold + sha256) bersama XGBoost
   di models/v2 & models/run2 dan dicatat di frozen_model.json. Baseline dinilai di UJI yang
   sama sebagai pembanding (metrics.json: uji_baseline_logreg). Pemilihan model tetap hanya
   dari validasi. (joblib.load hanya atas artefak beku kita sendiri; sha256 diverifikasi
   dulu agar tidak memuat berkas yang berubah.)
4. Metrik PER AKTIVITAS ground truth (unit = satu serangan, bukan per flow yang berkorelasi).
   metrics.json: per_aktivitas_uji & per_aktivitas_evasion. Untuk tiap kelas serangan:
   n_aktivitas, n_terdeteksi, rasio_deteksi_aktivitas + Wilson 95% pada tingkat aktivitas,
   median flow sampai alert pertama, median detik dari t_start ke flow.start alert pertama.
   Untuk benign: n_aktivitas & n_aktivitas_dengan_FP. Angka per-flow (Wilson per-flow) tetap
   dilaporkan berdampingan, dengan catatan bahwa interval per-flow terlalu sempit karena
   flow dalam satu serangan tidak saling bebas.

## BUG split batch E ditemukan saat verifikasi (diperbaiki)
run2_capture.py menulis split tingkat-batch ("mixed") untuk SEMUA sesi, padahal sesi rantai
batch E punya split sendiri (ctrain*->train, cval01->val, ctest01->test). Akibatnya sesi
rantai akan jatuh ke luar train/val/test dan tidak ikut dilatih/divalidasi/diuji, meski
sudah ditambahkan ke run2_build (Fix#1). Diperbaiki: run2_capture.py kini pakai split
per-sesi; sessions.jsonl & ground_truth.jsonl yang telanjur terekam dipatch pakai split
dari plan.json (backup *.pre_splitfix.bak). Hasil: 9 train (6 dasar+3 rantai), 3 val
(2+1), 4 test (3+1), 1 evasion. Flow mentah tidak terpengaruh (hanya metadata split).

## Tinjauan uji live (orchestrator) - 5 koreksi prosedur, APPLIED
1. Latensi off vs on tidak setara: drain tetap 15s memotong antrean off (10.512 flow, 20s)
   sedangkan on 26.981 flow (70s). Diperbaiki: drain tetap diganti drain_until_idle (scored
   stabil 10s DAN scored>=XLEN stream 'flows'), batas 6 menit. Beban dibuat identik off/on.
   Dicatat flows_in_stream, scored, queue_remaining, throughput (flow/s) di
   live_latency_<flag>_meta.json. Lari lama disimpan sebagai live_latency_<flag>_terpotong.jsonl
   (tidak dihapus). Lari off & on DIULANG dengan prosedur baru.
2. Inferensi dilaporkan terpisah: off (per-flow ~2,04ms) vs on (per-flow share ~0,018ms,
   per-batch ~3,5ms untuk batch 200). latency_summary kini punya inferensi_per_flow_ms dan
   inferensi_per_batch_ms terpisah. Kalimat "inferensi tetap ~2ms" DIKOREKSI di LAPORAN.
3. MTTD/MTTR tidak lagi hanya port_scan: cmd_response kini per kelas dengan per_rep_clean
   sama - port_scan 10 ulangan, brute_force 5, http_flood 5 - skrip lab yang ada, tetap
   hanya jaringan lab. Dilaporkan TERPISAH per kelas (soar_response.json: per_kelas).
4. Tiap ulangan menyimpan scored flow mentah (results/run2/response_reps/<kelas>_repNN_<ip>.jsonl)
   dan menghitung durasi_serangan_s, waktu_blokir_sejak_awal_serangan_s, dan
   serangan_selesai_sebelum_blok. Bila serangan (mis. port scan cepat) selesai sebelum blok
   aktif, dilaporkan apa adanya: blok mencegah aktivitas lanjutan IP itu, bukan menghentikan
   scan yang sudah jalan.
5. MTTR dilabeli "waktu RESPONS OTOMATIS di lab, belum mencakup pemulihan layanan".
Model, ambang (0,00047), dan policy.json TIDAK diubah.

## Penafsiran uji live untuk LAPORAN (dikonfirmasi orchestrator)
1. brute_force MTTR ~15s BUKAN karena penegakan lambat (iptables 0,02-0,19s), melainkan
   Suricata menerbitkan flow saat koneksi TUTUP: 13 koneksi gelombang pertama dibuka dalam
   ~0,5s tapi baru tutup ~18s kemudian, dan policy butuh 3 alert/60s. Jadi gelombang pertama
   lolos, lalu percobaan akun berikutnya terhenti (tidak ada flow baru sesudah blok di kelima
   ulangan). "selesai_sebelum_blok" hanya untuk gelombang koneksi pertama.
2. http_flood sesudah blok: scored.jsonl tidak punya hitungan paket, jadi dilaporkan jumlah +
   laju. Pra-blok ~350-450 flow/s (jendela ~2s), pasca-blok turun ke ~0,8-1,0 flow/s (29-35
   flow selama ~35s) -> blok memangkas laju efektif ~99,8%; sisa kecil = koneksi tertunda yang
   Suricata laporkan belakangan, bukan trafik baru yang berhasil.
3. KETERBATASAN rate limit: lari terakhir memblok 6 IP, bukan 5. Sebab rate:{menit} di
   soar/app.py adalah jendela KALENDER per menit; uji melewati pergantian menit sehingga
   sampai 10 blok bisa terjadi dalam 60 detik yang melintasi dua menit. Dilaporkan sebagai
   keterbatasan; kode TIDAK diubah sekarang.
4. Kibana: siem_kibana_status.json KOSONG, jadi klaim Kibana untuk run2 dihapus. Bukti SIEM
   run2 = Elasticsearch hidup diindeks langsung (siem_counts.json: aisoc-alerts & aisoc-flows,
   status cluster green) + siem_alerts_sample.json. Kibana tidak diverifikasi di run2.
