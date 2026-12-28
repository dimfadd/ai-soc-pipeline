"""Bangun paper (docx, dua kolom gaya IEEE) dari metrik run2. Angka dibaca dari berkas hasil."""
import json
from pathlib import Path
from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.text import WD_ALIGN_PARAGRAPH as AL
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor
from docx.enum.text import WD_COLOR_INDEX
R = Path(__file__).resolve().parents[1]; O = R / "results" / "run2"
J = lambda f: json.load(open(O / f, encoding="utf-8"))
M, S, B, K = J("metrics.json"), J("soar_response.json")["per_kelas"], J("beban_analis.json"), J("latency_summary.json")
def n(v, d=2):
    from decimal import Decimal, ROUND_HALF_UP
    return str(Decimal(str(round(v, 6))).quantize(Decimal(1).scaleb(-d), ROUND_HALF_UP)).replace(".", ",")
def r(v): return f"{v:,}".replace(",", ".")
X, LR = M["uji_keseluruhan"], M["uji_baseline_logreg"]
mf = lambda m: sum(c["f1"] for c in m["per_kelas"]) / 4
FPR = n(X["fpr"] * 100)
menit = B["durasi_sesi_uji_jam"] * 60
md = lambda k, f: S[k][f]["median"]
assert X["n"] == 63161 and B["naik_ke_analis"] == 37 and X["benign_fp"] == 166

d = Document(); st = d.styles["Normal"]; st.font.name = "Times New Roman"; st.font.size = Pt(10)
st.element.rPr.rFonts.set(qn("w:eastAsia"), "Times New Roman"); st.paragraph_format.space_after = Pt(0); st.paragraph_format.space_before = Pt(0)
lang = OxmlElement("w:lang"); lang.set(qn("w:val"), "id-ID"); st.element.rPr.append(lang)
h = OxmlElement("w:autoHyphenation"); h.set(qn("w:val"), "false"); d.settings.element.append(h)
d.core_properties.title = "Implementasi Sistem Keamanan Siber Berbasis AI dari Pengumpulan Log hingga Respons Otomatis"
d.core_properties.author = "Dimas Fadilah Permana R, Husnul Khotimah"
for i, sz in ((1, 10), (2, 10)):
    s = d.styles[f"Heading {i}"]; s.font.name = "Times New Roman"; s.font.size = Pt(sz); s.font.bold = False; s.font.italic = i == 2
    s.font.small_caps = i == 1; s.font.color.rgb = RGBColor(0, 0, 0); rf = s.element.rPr.rFonts
    for a in ("asciiTheme", "hAnsiTheme", "eastAsiaTheme", "cstheme"): rf.attrib.pop(qn("w:" + a), None)
    for a in ("ascii", "hAnsi", "eastAsia", "cs"): rf.set(qn("w:" + a), "Times New Roman")
    s.paragraph_format.space_before = Pt(8 if i == 1 else 6); s.paragraph_format.space_after = Pt(3); s.paragraph_format.keep_with_next = True
    s.paragraph_format.alignment = AL.CENTER if i == 1 else AL.LEFT

def kol(sec, c):
    sec.page_width, sec.page_height = Cm(21), Cm(29.7); sec.top_margin, sec.bottom_margin = Cm(1.9), Cm(2.5); sec.left_margin = sec.right_margin = Cm(1.6)
    e = sec._sectPr.find(qn("w:cols"))
    if e is None: e = OxmlElement("w:cols"); sec._sectPr.append(e)
    e.set(qn("w:num"), str(c)); e.set(qn("w:space"), "360")
def bagian(c): kol(d.add_section(WD_SECTION.CONTINUOUS), c)
def par(t, ind=True, al=AL.JUSTIFY, sz=None, it=False, b=False, bef=0, aft=0, keep=False):
    p = d.add_paragraph(); p.alignment = al; f = p.paragraph_format
    f.first_line_indent = Cm(.5) if ind else None; f.space_before, f.space_after, f.keep_with_next = Pt(bef), Pt(aft), keep
    for i, s in enumerate(t.split("_")):          # _miring_
        if s: q = p.add_run(s.replace("§", "_")); q.italic = (i % 2 == 1) != it; q.bold = b; q.font.size = Pt(sz) if sz else None
    return p
def H1(t): d.add_heading(t, 1)
def H2(t): d.add_heading(t, 2)
def gb(f, w, cap):
    p = d.add_paragraph(); p.alignment = AL.CENTER; p.paragraph_format.space_before = Pt(6); p.paragraph_format.keep_with_next = True
    p.add_run().add_picture(str(f), width=Cm(w)); q = par(cap, ind=False, al=AL.JUSTIFY if w < 10 else AL.CENTER, sz=8, bef=3, aft=8)
def garis(t, tepi=("top", "bottom", "insideH")):
    b = OxmlElement("w:tblBorders")
    for s in tepi:
        e = OxmlElement("w:" + s); [e.set(qn("w:" + a), v) for a, v in (("val", "single"), ("sz", "4"), ("color", "000000"))]; b.append(e)
    t._tbl.tblPr.append(b)
def tab(no, jd, hd, rows, w, kiri=1):
    par(f"TABEL {no}", ind=False, al=AL.CENTER, sz=8, bef=8, keep=True); p = par(jd, ind=False, al=AL.CENTER, sz=8, aft=3, keep=True)
    for q in p.runs: q.font.small_caps = True
    t = d.add_table(0, len(hd)); t.alignment = 1; t.autofit = False; garis(t)
    for i, row in enumerate([hd] + rows):
        tr = t.add_row(); c = OxmlElement("w:cantSplit"); tr._tr.get_or_add_trPr().append(c)
        for j, v in enumerate(row):
            ce = tr.cells[j]; ce.width = Cm(w[j]); p = ce.paragraphs[0]; p.alignment = AL.LEFT if j < kiri else AL.CENTER
            p.paragraph_format.space_before = p.paragraph_format.space_after = Pt(1.5); p.paragraph_format.keep_with_next = i < len(rows)
            q = p.add_run(str(v)); q.font.size = Pt(8); q.bold = i == 0
    par("", ind=False, sz=5)
    return t

kol(d.sections[0], 1)
par("Implementasi Sistem Keamanan Siber Berbasis AI dari Pengumpulan Log hingga Respons Otomatis", ind=False, al=AL.CENTER, sz=22, aft=10)
t = d.add_table(1, 2); t.alignment = 1
for c, (nm, nim) in zip(t.rows[0].cells, (("Dimas Fadilah Permana R", "25.55.1752"), ("Husnul Khotimah", "25.55.1758"))):
    for i, x in enumerate((nm, "S2 Informatika PJJ", "Universitas Amikom Yogyakarta", "Yogyakarta, Indonesia", f"NIM {nim}")):
        p = c.paragraphs[0] if i == 0 else c.add_paragraph(); p.alignment = AL.CENTER; q = p.add_run(x); q.font.size = Pt(11 if i == 0 else 10); q.italic = i in (1, 2)
par("", ind=False, sz=8)
bagian(2)
ABS = (f"Tim _security operations center_ (SOC) menerima alert lebih banyak daripada yang sanggup diperiksa, sedangkan blokir otomatis yang keliru dapat memutus layanan yang sah. "
 f"Penelitian ini membangun prototipe keamanan siber lima lapisan di lab terisolasi, mulai dari sensor Suricata, Redis Stream, inferensi XGBoost dengan penjelasan TreeSHAP, Elasticsearch, hingga respons bertingkat melalui iptables. "
 f"Model dilatih pada sembilan sesi rekaman dan diuji pada empat sesi terpisah berisi port scan, brute force SSH, dan banjir HTTP, lalu pada dua serangan lambat sebagai uji evasion. "
 f"Pada {r(X['n'])} flow uji, macro-F1 mencapai {n(mf(X), 3)} dan seluruh flow serangan terdeteksi. False positive rate sebesar {FPR}% menaikkan {B['naik_ke_analis']} alert palsu ke analis dalam {n(menit, 1)} menit, tetapi tidak satu pun memenuhi syarat blokir otomatis. "
 f"Pada 20 ulangan serangan langsung, median MTTD per jenis serangan berkisar {n(md('port_scan','mttd_s'), 1)} sampai {n(md('brute_force','mttd_s'), 1)} detik dan median MTTR {n(md('port_scan','mttr_s'))} sampai {n(md('brute_force','mttr_s'), 1)} detik. "
 f"Penilaian berkelompok menurunkan median latensi saat banjir dari 72,7 menjadi 13,0 detik. "
 f"Syarat blokir yang dipisahkan dari ambang deteksi terbukti menahan dampak alarm palsu di lab ini, sementara beban analis dan generalisasi ke jaringan nyata masih perlu dibenahi.")
nk = len(ABS.replace("_", "").split()); print("kata abstrak:", nk); assert 150 <= nk <= 200
p = par("Abstrak. " + ABS, ind=False, sz=9, b=True, aft=4)
p = par("Kata kunci: deteksi intrusi, SOC, XGBoost, explainable AI, SIEM, SOAR, MITRE ATT&CK", ind=False, sz=9, b=True, it=True, aft=4)

H1("I. Pendahuluan")
par("Analis SOC bekerja di bawah aliran alert yang tidak sebanding dengan jumlah orang yang memeriksanya. Tariq dkk. [1] menelusuri kelelahan akibat alert ini ke empat sebab, yaitu kekurangan tenaga ahli, tingginya alarm palsu, dasbor yang terpisah-pisah, dan prosedur kerja yang tidak efisien. Mereka juga mengingatkan bahwa penyaringan alert berkeyakinan rendah dapat menyembunyikan serangan yang jarang terjadi tetapi berdampak besar. Jadi, mengurangi alert saja belum tentu membuat organisasi lebih aman.")
par("Machine learning menawarkan pemilahan alert yang lebih cepat, dan security orchestration, automation, and response (SOAR) menawarkan tindakan tanpa menunggu analis. Penggabungan keduanya membawa risiko baru. Satu kesalahan klasifikasi yang dulu hanya menambah antrean kini dapat memblokir pengguna sah. Tilbury dan Flowerday [2] mencatat bahwa 42 dari 48 artikel yang mereka tinjau tetap mendukung keterlibatan analis, dan tingkat otomasi yang dianjurkan makin rendah ketika proses mendekati tahap respons.")
par("Penelitian ini berangkat dari tiga pertanyaan. Pertama, apakah telemetri jaringan, inferensi model, SIEM, dan SOAR berbasis perangkat lunak terbuka dapat dirangkai menjadi satu alur yang berjalan langsung? Kedua, seberapa baik model mengenali serangan pada sesi yang tidak pernah dilihatnya, termasuk serangan yang diperlambat? Ketiga, apakah aturan respons bertingkat mampu mencegah alarm palsu berubah menjadi pemblokiran?")
par("Kontribusi penelitian ini mencakup prototipe lima lapisan yang dapat dijalankan ulang dengan Docker Compose, prosedur pengujian yang memisahkan data per sesi dan membekukan model sebelum data uji dinilai, serta pengukuran waktu deteksi dan respons per jenis serangan. Kami juga melaporkan kegagalan yang muncul selama pengujian, termasuk satu rancangan data awal yang menghasilkan model keliru dan harus diulang.")

H1("II. Tinjauan Pustaka dan Arsitektur Sistem")
H2("A. Penelitian Terkait")
par("Chamkar dkk. [3] menambahkan Random Forest ke Wazuh dan memperoleh akurasi 0,972 dengan false positive rate (FPR) 0,03 pada pembagian data acak 80:20. Pembagian acak seperti itu berisiko menempatkan flow dari serangan yang sama di data latih dan data uji. Cantone dkk. [4] memperlihatkan besarnya masalah generalisasi ketika model yang dilatih pada satu dataset diuji pada dataset lain. Rata-rata Matthews correlation coefficient turun dari 94,63% menjadi 29,35%. Dari sisi fitur, Sarhan dkk. [5] membuang alamat IP, port, dan penanda waktu agar model tidak menghafal identitas penyerang.")
par("Pada lapisan pemantauan, Manzoor dkk. [6] membandingkan empat SIEM terbuka untuk usaha kecil dan menengah, lalu menyarankan integrasi SOAR dan AI sebagai langkah berikutnya. Daniel dkk. [7] menemukan banyak aturan deteksi jaringan yang tidak menjelaskan teknik serangan terkait sehingga triase menjadi sulit. Pada 973 aturan Snort, support vector machine mencapai F1 0,87 dalam melabeli teknik MITRE ATT&CK, sedangkan model bahasa besar terbaik mencapai 0,62.")
par("Arreche dkk. [8] mengevaluasi SHAP dan LIME dengan enam metrik pada tiga dataset intrusi. SHAP umumnya lebih unggul dan lebih cepat untuk penjelasan lokal, tetapi mereka menilai keduanya belum layak dipakai apa adanya di lingkungan produksi. Untuk respons, Ismail dkk. [9] mengusulkan agen berbasis model bahasa yang meringkas playbook 38 langkah menjadi 10 tindakan. Rancangan mereka meminta persetujuan manusia sebelum eksekusi, dan dalam uji cobanya agen gagal menjalankan iptables karena terbentur hak akses sudo.")
par("Ketahanan terhadap evasion masih diperdebatkan. elShehaby dan Matrawy [10] menyaring 97 studi dan hanya menemukan empat serangan yang memenuhi kriteria praktis mereka. Debicha dkk. [11] menunjukkan sisi lain. Dengan mengubah durasi, jumlah paket, dan jumlah byte, serangan mereka menekan tingkat deteksi rata-rata sampai 8,1% pada botnet Rbot. Ketiga besaran tersebut juga menjadi masukan model dalam penelitian ini.")
par("Studi-studi di atas umumnya berfokus pada satu lapisan. Prototipe ini menempatkan kelimanya dalam satu alur, lalu mengukur akibat kesalahan model sampai ke tindakan yang diambil di firewall.")
H2("B. Arsitektur Lima Lapisan")
par("Gambar 1 menunjukkan alur data dari lab ke firewall. Suricata mendengarkan antarmuka jaringan target dan menulis catatan flow dalam format JSON. Layanan Python membaca catatan tersebut, menghitung fitur, lalu mengirimkannya melalui Redis Stream. Layanan FastAPI memberi skor ancaman, kelas serangan, dan lima fitur penyumbang terbesar. Komponen korelasi melengkapi alert dengan teknik MITRE ATT&CK, mengindeksnya ke Elasticsearch, dan memanggil SOAR. Tabel I merinci perangkat lunak setiap lapisan.")
bagian(1); gb(R / "results/fig_arsitektur.png", 16.2, "Gambar 1. Arsitektur lima lapisan beserta aliran data dari lab ke firewall."); bagian(2)
tab("I", "Perangkat Lunak per Lapisan", ["Lapisan", "Komponen", "Keluaran"], [
 ["1. Pengumpulan", "Suricata 7.0.10", "Catatan flow (eve.json)"], ["2. Pra-pemrosesan", "Python, Redis 7", "Vektor fitur per flow"],
 ["3. Inferensi AI", "FastAPI 0.115, XGBoost 2.1", "Skor, kelas, fitur SHAP"], ["4. Korelasi, SIEM", "Elasticsearch dan Kibana 8.19", "Alert dengan ATT&CK"],
 ["5. Respons", "FastAPI, iptables", "Catat, eskalasi, blokir"]], [2.6, 3.2, 2.8], 3)
par("Seluruh komponen berjalan sebagai kontainer di WSL2 dengan memori 4 GB pada laptop Intel Core i5-1235U. Jaringan lab dan jaringan kendali sama-sama bersifat internal, sehingga lalu lintas serangan tidak dapat keluar ke internet. Hanya satu komponen, yaitu _enforcer_, yang berwenang mengubah firewall target.")
par("Skema alert memuat waktu, identitas alert, alamat sumber yang disamarkan, port tujuan, skor, kelas, versi model, jumlah alert dari sumber yang sama dalam 60 detik, fitur penyumbang, teknik MITRE ATT&CK, dan tindakan SOAR. Contoh dari serangan brute force yang sebenarnya disajikan pada Bagian IV-C.")
H2("C. Optimasi Latensi")
par("Versi awal mengirim satu permintaan HTTP ke layanan inferensi untuk setiap flow. Cara ini membuat antrean menumpuk ketika banjir HTTP menghasilkan ratusan flow per detik. Versi akhir mengambil sampai 200 flow dari Redis dan menilainya dalam satu panggilan. Penjelasan TreeSHAP hanya dihitung untuk flow yang menjadi alert.")

H1("III. Metodologi")
H2("A. Pengumpulan Data dan Rekayasa Fitur")
par("Data direkam dalam 17 sesi. Setiap sesi memakai beberapa alamat penyerang dan pengguna normal yang aktif bersamaan. Lalu lintas normal terdiri atas unduhan HTTP dan login SSH yang sah dengan jeda acak. Lima sesi dirancang berantai, artinya satu alamat dapat berpindah dari aktivitas normal ke serangan, atau sebaliknya. Label ditetapkan dari alamat sumber dan waktu mulai flow yang dicocokkan dengan catatan aktivitas pembangkit lalu lintas. Seluruh 232.460 flow memperoleh label.")
tab("II", "Jumlah Flow per Pembagian Data", ["Data", "Sesi", "Benign", "Port scan", "Brute force", "Banjir HTTP"], [
 ["Latih", 9, "6.548", "28.783", "2.135", "93.793"], ["Validasi", 3, "1.833", "7.129", "732", "27.293"], ["Uji", 4, "2.755", "10.534", "912", "48.960"], ["Evasion", 1, "755", "228*", "70*", "0"]],
 [1.5, .9, 1.4, 1.5, 1.6, 1.7])
par("* Varian lambat yang tidak ada di data latih.", ind=False, sz=8, aft=6)
par("Pembagian data dilakukan per sesi seperti pada Tabel II, sehingga flow dari satu serangan tidak tersebar ke data latih dan data uji. Tiga himpunan fitur dibandingkan. Himpunan pertama memuat 14 fitur flow, yaitu durasi, jumlah paket dan byte dua arah, ukuran rata-rata paket, rasio byte, penanda tanpa balasan, protokol, dan jenis layanan. Dua himpunan lain menambahkan statistik per sumber dalam jendela 60 detik dan 600 detik. Sejalan dengan Sarhan dkk. [5], alamat IP tidak pernah menjadi fitur.")
H2("B. Pelatihan, Penjelasan, dan Pemetaan Serangan")
par("XGBoost dilatih dengan 250 pohon, kedalaman 6, dan laju belajar 0,15. Data latih dibatasi 3.000 flow per kelas karena banjir HTTP jauh lebih banyak daripada kelas lain. Regresi logistik dengan 24 fitur menjadi pembanding. Skor ancaman didefinisikan sebagai satu dikurangi probabilitas kelas benign. Ambang alert diambil dari kuantil 95% skor benign pada data validasi, dengan sasaran FPR 5%.")
par("Himpunan 14 fitur flow terpilih karena macro-F1 validasinya paling tinggi, yaitu 0,9915. Selisihnya dengan himpunan 19 fitur (0,9910) dan 24 fitur (0,9912) sangat tipis, sehingga pilihan ini terutama menguntungkan karena modelnya lebih sederhana. Ambang yang dihasilkan adalah 0,00047. Model dan ambang kemudian dibekukan, dan nilai hash SHA-256 berkas model diperiksa setiap kali metrik uji dihitung.")
par("Setiap alert menyertakan nilai TreeSHAP dari lima fitur dengan pengaruh terbesar. Port scan dipetakan ke T1046 (Network Service Discovery), brute force ke T1110.001 (Password Guessing), dan banjir HTTP ke T1499.002 (Service Exhaustion Flood).")
H2("C. Playbook Respons Bertingkat")
par("SOAR memakai syarat yang lebih ketat daripada ambang alert. Alamat baru diblokir otomatis bila skornya minimal 0,9 dan sudah ada minimal tiga alert dalam 60 detik. Alert lain dinaikkan ke analis paling banyak sekali per alamat dalam 60 detik, dan sisanya dicatat. Alamat dalam whitelist tidak pernah diblokir, dan pemeriksaan whitelist diulang di enforcer. Blokir otomatis dibatasi lima kali per menit dan dilepas setelah 10 menit. Analis dapat menyetujui, menolak, atau membatalkan blokir. Intelijen ancaman eksternal belum diintegrasikan.")
H2("D. Skenario Pengujian")
par("Pengujian berlangsung dalam empat tahap. Tahap baseline mengukur FPR pada lalu lintas normal, termasuk yang berasal dari alamat bekas penyerang. Tahap red teaming menjalankan port scan dengan Nmap, brute force SSH dengan Hydra, dan banjir HTTP dengan curl paralel. Uji evasion memakai pemindaian berjeda 1,2 detik antarport dan percobaan sandi berjeda 2,5 detik, masing-masing dari alamat tanpa riwayat serangan. Tahap validasi menghitung metrik dari model beku, lalu mengukur respons langsung sebanyak 10 ulangan untuk port scan dan masing-masing 5 ulangan untuk dua serangan lain. Tahap tuning membandingkan dua cara penilaian dengan beban yang sama sampai antrean kosong.")
par("Mean time to detect (MTTD) dihitung dari awal flow serangan pertama sampai alert pertama. Mean time to respond (MTTR) dihitung dari alert pertama sampai aturan iptables aktif, jadi pemulihan layanan tidak termasuk. Kami melaporkan median karena jumlah ulangannya sedikit. Interval kepercayaan 95% memakai metode Wilson.")
par("Tahap tuning juga mencakup perbaikan rancangan data. Pada percobaan awal, semua lalu lintas berasal dari satu alamat dengan urutan serangan yang tetap. Model saat itu belajar dari urutan tersebut. Ketika 74 flow normal diputar ulang sesudah port scan atau banjir HTTP, seluruhnya ditandai sebagai banjir HTTP. Data itu tidak dipakai untuk hasil di bawah, dan perekaman diulang dengan rancangan multisumber.")

H1("IV. Hasil dan Pembahasan")
H2("A. Kinerja Deteksi")
def brs(k): a, b = next(c for c in X["per_kelas"] if c["kelas"] == k), next(c for c in LR["per_kelas"] if c["kelas"] == k); return [n(a["precision"], 3), n(a["recall"], 3), n(a["f1"], 3), n(b["precision"], 3), n(b["recall"], 3), n(b["f1"], 3)]
t3 = tab("III", "Kinerja pada Data Uji", ["", "", "", "", "", "", ""], [["Kelas", "P", "R", "F1", "P", "R", "F1"]] + [[l] + brs(k) for l, k in (("Benign", "benign"), ("Port scan", "port_scan"), ("Brute force", "brute_force"), ("Banjir HTTP", "http_flood"))] +
 [["Macro-F1", "", "", n(mf(X), 3), "", "", n(mf(LR), 3)], ["FPR", "", "", FPR + "%", "", "", n(LR["fpr"] * 100) + "%"]], [1.9, 1.05, 1.05, 1.25, 1.05, 1.05, 1.25])
for a, b, x in ((1, 3, "XGBoost"), (4, 6, "Regresi logistik")):
    c = t3.cell(0, a).merge(t3.cell(0, b))
    for q in c.paragraphs[1:]: q._p.getparent().remove(q._p)
    c.paragraphs[0].runs[0].text = x
par("P = precision, R = recall. Pembulatan tiga desimal membuat beberapa nilai tampak 1,000.", ind=False, sz=8, aft=6)
par(f"Tabel III merangkum hasil pada {r(X['n'])} flow uji. XGBoost menandai seluruh 60.406 flow serangan sebagai alert, dan hanya satu flow banjir HTTP yang keliru dinamai port scan. Harga yang dibayar terlihat pada kelas benign. Sebanyak {X['benign_fp']} dari {r(X['benign_n'])} flow normal menjadi alarm palsu, sehingga FPR mencapai {FPR}% dengan interval {n(X['fpr_wilson95'][0]*100,1)} sampai {n(X['fpr_wilson95'][1]*100,1)}%. Regresi logistik lebih hemat alarm palsu ({n(LR['fpr']*100)}%), tetapi melewatkan 315 flow banjir HTTP.")
par("Interval tersebut memperlakukan flow sebagai pengamatan bebas, padahal flow dalam satu serangan saling berkaitan. Karena itu, kami juga menghitung per aktivitas. Kedelapan belas aktivitas serangan pada data uji terdeteksi sejak flow pertamanya. Dengan jumlah sekecil itu, batas bawah interval kepercayaannya hanya 82%. Di sisi lain, ke-16 aktivitas normal masing-masing memicu sedikitnya satu alarm palsu.")
gb(O / "fig_fpr.png", 8.4, "Gambar 2. FPR pada data uji menurut aktivitas sebelumnya dari alamat yang sama. Garis putus-putus menandai sasaran 5%, garis mendatar menunjukkan interval Wilson 95%, dan angka di kanan adalah alarm palsu per flow normal.")
par("Gambar 2 memperlihatkan bahwa FPR lebih tinggi pada alamat yang baru saja melakukan brute force, yaitu 11,1%. Model terpilih tidak menyimpan riwayat per alamat, sehingga perbedaan ini tidak dapat dijelaskan oleh ingatan model terhadap serangan sebelumnya. Penyebabnya belum kami telusuri, dan sebagian interval masih saling tumpang tindih.")
par("Ambang 0,00047 merupakan akibat langsung dari aturan kuantil. Skor benign di lab ini hampir semuanya mendekati nol, dan aturan tersebut tetap memaksa sekitar 5% di antaranya menjadi alert. Skor alarm palsu tertinggi hanya 0,43. Sebagai analisis sensitivitas setelah pengujian, ambang 0,5 menghilangkan semua alarm palsu pada 3.510 flow normal dari sesi uji dan evasion, dengan dua flow serangan uji yang lolos. Angka ini tidak kami jadikan hasil utama karena diperoleh setelah melihat data uji. Pelajarannya, sasaran FPR yang tetap kurang cocok ketika kedua kelas sudah terpisah jauh.")
H2("B. Uji Evasion")
par("Model menandai seluruh 228 flow pemindaian lambat dan 70 flow brute force lambat. Hasil ini masuk akal karena fitur yang dipakai menggambarkan bentuk satu koneksi, sehingga penambahan jeda antarkoneksi tidak mengubah nilainya. Uji ini hanya mencakup satu aktivitas untuk setiap varian. Manipulasi durasi, paket, dan byte seperti yang dilakukan Debicha dkk. [11] belum diuji, dan justru di situlah model ini kemungkinan lemah karena durasi serta ukuran paket mendominasi penjelasan SHAP pada contoh di Gambar 3.")
H2("C. Bukti Alur dari Log hingga Blokir")
E_ = json.load(open(O / "bukti/jejak_brute_force.json")); F, A, D, N = E_["flow_suricata"], E_["alert"], E_["keputusan_soar"], E_["penegakan"]
jj = lambda o: json.dumps(o, ensure_ascii=False)
isi = [("(a) Catatan flow Suricata", [f'"timestamp": "{F["timestamp"]}",', f'"src_ip": "{F["src_ip"]}", "dest_port": {F["dest_port"]},', f'"app_proto": "{F["app_proto"]}",', f'"pkts_toserver": {F["flow"]["pkts_toserver"]}, "pkts_toclient": {F["flow"]["pkts_toclient"]},', f'"start": "{F["flow"]["start"]}",', f'"end": "{F["flow"]["end"]}"']),
 ("(b) Alert setelah inferensi dan korelasi", [f'"@timestamp": "{A["@timestamp"]}",', f'"alert_id": "{A["alert_id"]}",', f'"src_pseudo": "{A["src_pseudo"]}",', f'"threat_score": {A["threat_score"]}, "alerts_60s": {A["alerts_60s"]},', f'"classification": "{A["classification"]}",', '"top_features": ['] + [f'  {{"name": "{q["name"]}", "value": {q["value"]}, "shap": {q["shap"]}}},' for q in A["top_features"][:2]] + ['  ...],', f'"mitre": {{"technique_id": "{A["mitre"]["technique_id"]}", ...}}']),
 ("(c) Keputusan SOAR dan penegakan", [f'"event": "{D["event"]}", "action": "{D["action"]}",', f'"alert_id": "{D["alert_id"]}", "by": "{D["by"]}"', f'"event": "{N["event"]}", "ip": "{N["ip"]}",', f'"rc": {N["rc"]}, "latency_s": {N["latency_s"]}'])]
t = d.add_table(0, 1); t.alignment = 1; garis(t, ("top", "bottom", "left", "right", "insideH"))
for jd, ls in isi:
    tr = t.add_row(); tr._tr.get_or_add_trPr().append(OxmlElement("w:cantSplit")); c = tr.cells[0]; c.width = Cm(8.5); p = c.paragraphs[0]; q = p.add_run(jd); q.font.size = Pt(8); q.italic = True; p.paragraph_format.keep_with_next = True; p.paragraph_format.space_before = Pt(2)
    for i, l in enumerate(ls):
        p = c.add_paragraph(); p.paragraph_format.keep_with_next = True; q = p.add_run(l); q.font.name = "Courier New"; q.font.size = Pt(6.8)
        if i == len(ls) - 1: p.paragraph_format.space_after = Pt(3)
par("Gambar 3. Satu kejadian brute force SSH dari log mentah sampai aturan blokir. Beberapa kolom dipersingkat.", ind=False, sz=8, bef=3, aft=8)
par("Gambar 3 mengikuti satu koneksi brute force dari lari respons. Suricata menerbitkan flow pada 08.29.48,59 UTC, dan alert terbentuk sekitar 0,04 detik kemudian. Alert ini adalah yang ketiga dalam 60 detik, sehingga syarat blokir terpenuhi. Enforcer memasang aturan iptables 0,146 detik setelah keputusan. SHAP menempatkan durasi 14,9 detik sebagai penyumbang terbesar, disusul ukuran rata-rata paket ke server. Penjelasan itu dapat diperiksa analis dengan membandingkannya ke log mentah.")
par("Gambar 4 diambil dari sesi terpisah ketika Elasticsearch menerima alert secara langsung. Dari 1.176 alert yang terindeks, 1.024 berupa port scan, 147 brute force, dan 5 banjir HTTP. Sesi itu tidak memuat serangan banjir HTTP, jadi kelima alert terakhir adalah alarm palsu. SOAR berjalan dalam mode pantau, sehingga tindakannya tercatat sebagai _would§block_.")
bagian(1); gb(O / "fig_siem.png", 16.8, "Gambar 4. Tampilan Kibana untuk alert yang diindeks langsung selama sesi SIEM. Waktu ditampilkan dalam WIB."); bagian(2)
H2("D. Kecepatan Deteksi dan Respons")
def rs(k, f): v = S[k][f]; return f"{n(v['median'])} ({n(v['min'])}–{n(v['max'])})".replace("–", " s.d. ")
tab("IV", "Waktu Deteksi dan Respons (Detik)", ["Serangan", "n", "MTTD", "MTTR"], [[l, S[k]["n_rep"], rs(k, "mttd_s"), rs(k, "mttr_s")] for l, k in (("Port scan", "port_scan"), ("Banjir HTTP", "http_flood"), ("Brute force", "brute_force"))], [2.0, .7, 2.9, 3.1])
par("Nilai berupa median dengan rentang minimum sampai maksimum.", ind=False, sz=8, aft=6)
par("Blokir otomatis berhasil pada seluruh 20 ulangan, tetapi manfaatnya berbeda untuk setiap serangan. Port scan terhadap 1.024 port selesai dalam sekitar 0,04 detik, jauh sebelum blokir aktif pada detik ke-2,2. Blokir di sini hanya mencegah tindakan lanjutan dari alamat tersebut. Pada banjir HTTP, blokir aktif ketika serangan masih berjalan. Setelahnya hanya tercatat 29 sampai 35 flow baru per ulangan selama sekitar 35 detik, dibandingkan ratusan flow per detik sebelumnya.")
par("Brute force memperlihatkan batas pendekatan berbasis flow. Hydra membuka 13 koneksi dalam setengah detik pertama, tetapi sebagian besar baru ditutup sekitar 18 detik kemudian. Suricata menerbitkan flow setelah koneksi berakhir, sementara playbook menunggu tiga alert. Akibatnya, MTTR mendekati 15 detik walaupun pemasangan aturan iptables paling lama hanya 0,21 detik. Gelombang pertama percobaan sandi telanjur lolos, lalu tidak ada koneksi baru setelah blokir pada kelima ulangan. Ismail dkk. [9] melaporkan waktu dalam hitungan menit untuk kasus serupa, tetapi definisi mereka mencakup analisis dan penyusunan perintah sehingga angkanya tidak sebanding.")
gb(O / "fig_latensi.png", 8.4, "Gambar 5. Median latensi pipa saat dua banjir HTTP, satu port scan, dan satu pengguna normal berjalan bersamaan.")
tab("V", "Dampak Penilaian Berkelompok", ["Ukuran", "Satu per satu", "Berkelompok"], [["Flow dinilai", "26.965", "26.854"], ["Throughput (flow/detik)", "151,2", "339,9"], ["Median latensi pipa (detik)", "72,7", "13,0"], ["Persentil 95 (detik)", "99,2", "21,3"], ["Inferensi per panggilan (ms)", "1,92", "3,50"]], [4.0, 2.2, 2.2])
par("Penilaian berkelompok menaikkan throughput 2,2 kali dan memangkas median latensi 5,6 kali (Tabel V dan Gambar 5). Waktu inferensi hanya beberapa milidetik pada kedua cara, sehingga hambatan utamanya berada di luar model. Antrean masih menumpuk sampai lebih dari 20 detik pada puncak banjir. MTTD di Tabel IV diukur dengan satu penyerang, jadi alert dapat datang lebih lambat bila beberapa serangan besar terjadi bersamaan.")
H2("E. Kontrol Risiko Otomasi")
par(f"Dari {X['benign_fp']} alarm palsu pada data uji, tidak satu pun mencapai skor 0,9. Dengan aturan playbook, {B['naik_ke_analis']} alert akan naik ke analis dan {B['hanya_dicatat']} hanya dicatat. Perhitungan ini dilakukan secara luring pada {n(menit, 1)} menit rekaman uji. Pemisahan ambang alert dari syarat blokir berhasil melindungi pengguna normal, tetapi bebannya berpindah ke analis. Jika lajunya bertahan, analis akan menerima sekitar {n(B['naik_per_jam'], 0)} eskalasi palsu per jam. Temuan ini sejalan dengan peringatan Tariq dkk. [1] tentang tarik-menarik antara recall dan precision.")
par("Uji fungsi dengan alert buatan menunjukkan bahwa alamat whitelist tidak diblokir, alert tunggal dinaikkan ke analis, dan blokir yang disetujui dapat dibatalkan. Persetujuan dan pembatalan dijalankan oleh skrip, sehingga perilaku analis manusia belum teruji. Dua kelemahan juga ditemukan. Batas lima blokir per menit dihitung menurut menit kalender, dan enam alamat sempat terblokir ketika pengujian melewati pergantian menit. Peninjauan kode setelah pengukuran juga menemukan bahwa batas 10 menit semula hanya menghapus catatan blokir, sedangkan aturan iptables tetap terpasang. Enforcer kemudian diperbaiki dan diuji terpisah dengan batas waktu 3 detik. Aturan terlepas sesuai jadwal, dan alamat yang sama dapat diblokir kembali. Angka pada Tabel IV berasal dari versi sebelum perbaikan, yang memakai langkah pemasangan aturan yang sama.")
H2("F. Pembanding pada Dataset Publik")
par("Sebagai pemeriksaan tambahan, XGBoost dilatih pada UNSW-NB15 memakai 14 fitur yang setara dengan keluaran Suricata. Pembagian latih dan uji mengikuti dataset aslinya, dan ambangnya memakai aturan FPR 5% yang sama. Model mencapai F1 0,920 dan recall 0,937, tetapi FPR pada data uji naik menjadi 12,3%. Selisih dari sasaran 5% memperingatkan bahwa ambang hasil validasi dapat meleset ketika sebaran datanya berubah. Hasil ini juga memberi gambaran bahwa angka di lab kami terlalu optimistis untuk jaringan nyata, searah dengan temuan Cantone dkk. [4].")
H2("G. Tata Kelola dan Etika")
par("UU No. 27 Tahun 2022 [12] memasukkan data yang dapat mengidentifikasi seseorang setelah dikombinasikan dengan informasi lain ke dalam cakupan data pribadi. Alamat IP dalam log SOC dapat memenuhi pengertian itu bila dihubungkan dengan catatan pelanggan atau perangkat. Prototipe ini mengganti alamat sumber di SIEM dan log audit SOAR dengan kode HMAC-SHA256, dan muatan paket tidak dikirim ke model maupun ke SIEM. Langkah ini masih tergolong pseudonimisasi. Pemegang kunci dapat mengaitkan kembali kode dengan alamat, sementara log kerja korelator dan enforcer masih menyimpan alamat asli karena diperlukan untuk memblokir.")
par("Pasal 10 undang-undang tersebut memberi subjek data hak untuk mengajukan keberatan atas keputusan yang semata-mata otomatis dan berdampak signifikan, sedangkan Pasal 34 mewajibkan penilaian dampak untuk pemrosesan berisiko tinggi. Batas waktu blokir, pembatalan oleh analis, dan log keputusan mendukung kebutuhan itu secara teknis. Organisasi yang menerapkannya tetap perlu menetapkan dasar pemrosesan, masa simpan log, dan prosedur keberatan.")
par("Dari sisi audit, setiap keputusan dapat ditelusuri melalui alert§id ke skor, versi model, fitur SHAP, dan tindakan firewall. Penjelasan SHAP tetap harus dibaca dengan hati-hati. Arreche dkk. [8] menunjukkan bahwa penjelasan post hoc dapat dibajak, dan kami belum menguji apakah penjelasan ini membantu analis mengambil keputusan yang lebih baik. Seluruh serangan hanya diarahkan ke target milik sendiri di jaringan lab yang terisolasi.")
H2("H. Keterbatasan")
par("Lalu lintas normal hanya berupa HTTP dan SSH buatan skrip, dan setiap serangan berasal dari satu jenis alat. Data latih dan data uji memang berasal dari sesi berbeda, tetapi lingkungan dan alatnya sama. Jumlah aktivitas serangan pada data uji hanya 18, dan setiap varian evasion diuji sekali. Lalu lintas HTTPS, serangan aplikasi seperti SQL injection, serta serangan terdistribusi belum dicakup. Fitur keamanan Elasticsearch juga tidak diaktifkan di lab, sehingga konfigurasi ini tidak boleh dipakai langsung di produksi.")

H1("V. Kesimpulan dan Pengembangan Lanjutan")
par(f"Kelima lapisan berhasil dirangkai menjadi satu alur yang berjalan langsung, dari log Suricata sampai aturan iptables. Pada sesi yang tidak pernah dilihat, model mengenali semua flow serangan termasuk varian lambat, dengan macro-F1 {n(mf(X), 3)} dan FPR {FPR}%. Aturan respons bertingkat menahan seluruh alarm palsu dari pemblokiran. Blokir paling bermanfaat untuk banjir HTTP, terlambat untuk port scan cepat, dan baru menghentikan brute force setelah gelombang pertama.")
par("Pengembangan berikutnya perlu menetapkan ambang dengan mempertimbangkan beban analis, lalu memvalidasinya pada data baru. Log autentikasi SSH dapat ditambahkan agar brute force dikenali sebelum koneksi berakhir. Batas blokir sebaiknya memakai jendela geser. Uji manipulasi fitur, lalu lintas dari jaringan nyata, dan penilaian oleh analis manusia juga diperlukan sebelum sistem semacam ini dipertimbangkan untuk operasi.")

H1("Lampiran Tautan Artefak")
p = par("Repositori kode: ", ind=False, al=AL.LEFT); U = "https://github.com/dimfadd/ai-soc-pipeline"
hl = OxmlElement("w:hyperlink"); hl.set(qn("r:id"), d.part.relate_to(U, "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink", is_external=True))
q = p.add_run(U); hl.append(q._r); p._p.append(hl)
p = par("Video demonstrasi: ", ind=False, al=AL.LEFT); q = p.add_run("[isi tautan video unlisted]"); q.font.highlight_color = WD_COLOR_INDEX.YELLOW
H1("Daftar Pustaka")
REF = ["S. Tariq, M. Baruwal Chhetri, S. Nepal, and C. Paris, “Alert fatigue in security operations centres: Research challenges and opportunities,” _ACM Comput. Surv._, vol. 57, no. 9, Art. no. 224, 2025, doi: 10.1145/3723158.",
"J. Tilbury and S. Flowerday, “Automation bias and complacency in security operation centers,” _Computers_, vol. 13, no. 7, Art. no. 165, 2024, doi: 10.3390/computers13070165.",
"S. A. Chamkar, M. Zaydi, Y. Maleh, and N. Gherabi, “Improving threat detection in Wazuh using machine learning techniques,” _J. Cybersecur. Priv._, vol. 5, no. 2, Art. no. 34, 2025, doi: 10.3390/jcp5020034.",
"M. Cantone, C. Marrocco, and A. Bria, “Machine learning in network intrusion detection: A cross-dataset generalization study,” _IEEE Access_, vol. 12, pp. 144489–144508, 2024, doi: 10.1109/ACCESS.2024.3472907.",
"M. Sarhan, S. Layeghy, and M. Portmann, “Towards a standard feature set for network intrusion detection system datasets,” _Mobile Netw. Appl._, vol. 27, no. 1, pp. 357–370, 2022, doi: 10.1007/s11036-021-01843-0.",
"J. Manzoor, A. Waleed, A. F. Jamali, and A. Masood, “Cybersecurity on a budget: Evaluating security and performance of open-source SIEM solutions for SMEs,” _PLoS ONE_, vol. 19, no. 3, Art. no. e0301183, 2024, doi: 10.1371/journal.pone.0301183.",
"N. Daniel _et al._, “Labeling network intrusion detection system (NIDS) rules with MITRE ATT&CK techniques: Machine learning vs. large language models,” _Big Data Cogn. Comput._, vol. 9, no. 2, Art. no. 23, 2025, doi: 10.3390/bdcc9020023.",
"O. Arreche, T. R. Guntur, J. W. Roberts, and M. Abdallah, “E-XAI: Evaluating black-box explainable AI frameworks for network intrusion detection,” _IEEE Access_, vol. 12, pp. 23954–23988, 2024, doi: 10.1109/ACCESS.2024.3365140.",
"Ismail _et al._, “Toward robust security orchestration and automated response in security operations centers with a hyper-automation approach using agentic artificial intelligence,” _Information_, vol. 16, no. 5, Art. no. 365, 2025, doi: 10.3390/info16050365.",
"M. elShehaby and A. Matrawy, “Evasion adversarial attacks remain impractical against ML-based network intrusion detection systems, especially dynamic ones,” _Cyber Secur. Appl._, vol. 4, Art. no. 100140, 2026, doi: 10.1016/j.csa.2026.100140.",
"I. Debicha, B. Cochez, T. Kenaza, T. Debatty, J.-M. Dricot, and W. Mees, “Adv-Bot: Realistic adversarial botnet attacks against network intrusion detection systems,” _Comput. Secur._, vol. 129, Art. no. 103176, 2023, doi: 10.1016/j.cose.2023.103176.",
"Republik Indonesia, _Undang-Undang Nomor 27 Tahun 2022 tentang Pelindungan Data Pribadi_, 2022."]
for i, x in enumerate(REF, 1):
    p = par(f"[{i}]\t{x}", ind=False, sz=8, aft=1.5, al=AL.LEFT); p.paragraph_format.left_indent = Cm(.65); p.paragraph_format.first_line_indent = Cm(-.65); p.paragraph_format.tab_stops.add_tab_stop(Cm(.65))
f = R / "paper" / "Paper Tugas 4 - AI Security System.docx"; d.save(f); print(f.name)
