# Distributed Password Leak Checker (k-Anonymity)

Aplikasi sistem terdistribusi untuk memeriksa kebocoran kata sandi menggunakan protokol privasi **k-Anonymity SHA-1** dan **Range-Based Sharding** (1 Gateway Server + 3 Shard Node), siap dijalankan lokal maupun dideploy ke **4 instance AWS EC2**.

## Ringkasan Arsitektur & Halaman Web

1. **Browser (Client)**:
   - Menghitung hash SHA-1 (40 karakter heksadesimal uppercase) di browser via Web Crypto API (`crypto.subtle.digest`), dengan fallback JavaScript otomatis apabila diakses melalui `http://` (misalnya Public IP EC2 tanpa domain/TLS).
   - Hanya mengirim **5 karakter prefix** ke Gateway; **35 karakter suffix** ditahan di browser untuk pencocokan lokal.
2. **Gateway Server (`gateway.py`, port `5000`)**:
   - Memvalidasi bahwa payload hanya berupa prefix 5 karakter (menolak plaintext maupun hash penuh 40 karakter).
   - Merutekan prefix berdasarkan karakter pertama ke 3 shard secara paralel menggunakan `concurrent.futures.ThreadPoolExecutor`:
     - `0-5` -> `Shard 1` (`SHARD_1_URL`)
     - `6-A` -> `Shard 2` (`SHARD_2_URL`)
     - `B-F` -> `Shard 3` (`SHARD_3_URL`)
   - Menyediakan 3 halaman antarmuka:
     - `/` : **Cek Sandi** (pemeriksaan 1 kata sandi + visual pemisahan hash k-Anonymity)
     - `/batch` : **Uji Batch** (uji 50+ sandi paralel vs sekuensial + log bukti privasi)
     - `/cluster` : **Status Cluster** (monitoring 3 shard node + ringkasan konfigurasi AWS EC2)
3. **3 Shard Node (`shard_node.py`, port `5001`, `5002`, `5003`)**:
   - Menyimpan partisi data masing-masing (`shard_0_5.txt`, `shard_6_A.txt`, `shard_B_F.txt`) dan melayani `GET /health` serta `GET /search?prefix=XXXXX`.

### Kata Sandi Uji Coba (Tersedia di Dataset Shard)
File `shard_0_5.txt`, `shard_6_A.txt`, dan `shard_B_F.txt` sudah tersedia di repo ini (berisi 30.000 dummy hash SHA-1 acak + 6 kata sandi bocor umum untuk pengujian). Kata sandi berikut akan terdeteksi **BOCOR**:
- `password` (`Shard 0-5`)
- `123456`, `rahasia123`, `mahasiswa123` (`Shard 6-A`)
- `qwerty`, `admin123` (`Shard B-F`)

Jika ingin mengacak ulang dataset, jalankan `python generate_data.py`.

---

## Struktur File

```text
password-leak-checker/
├── .env.example
├── .gitignore
├── gateway.py
├── generate_data.py
├── README.md
├── requirements.txt
├── shard_0_5.txt
├── shard_6_A.txt
├── shard_B_F.txt
├── shard_node.py
└── templates/
    ├── base.html
    ├── batch.html
    ├── cluster.html
    └── index.html
```

---

## Cara Menjalankan Lokal (Untuk Tes Sebelum Deploy)

```bash
pip install -r requirements.txt
```

Buka 4 terminal di folder proyek dan jalankan masing-masing satu perintah:
- Terminal 1: `python shard_node.py --port 5001 --file shard_0_5.txt`
- Terminal 2: `python shard_node.py --port 5002 --file shard_6_A.txt`
- Terminal 3: `python shard_node.py --port 5003 --file shard_B_F.txt`
- Terminal 4: `python gateway.py`

Buka `http://127.0.0.1:5000` di browser.

---

## Langkah Selanjutnya: Konfigurasi & Deploy ke 4 Instance AWS EC2

Repo ini sudah siap langsung dipakai di AWS EC2. Ikuti langkah berikut secara berurutan.

### Langkah 1: Siapkan 4 Instance EC2 dalam 1 VPC
Buat 4 instance EC2 (disarankan **Ubuntu 22.04 / 24.04 LTS**, `t2.micro` atau `t3.micro`) di VPC dan Region yang sama:

| Instance | Peran | File yang Dijalankan | Port |
| :--- | :--- | :--- | :--- |
| **EC2-1** | Gateway Server + Web UI | `gateway.py` | `5000` |
| **EC2-2** | Shard 0-5 | `shard_node.py --port 5001 --file shard_0_5.txt` | `5001` |
| **EC2-3** | Shard 6-A | `shard_node.py --port 5002 --file shard_6_A.txt` | `5002` |
| **EC2-4** | Shard B-F | `shard_node.py --port 5003 --file shard_B_F.txt` | `5003` |

Catat **Private IPv4** milik EC2-2, EC2-3, EC2-4 dan **Public IPv4** milik EC2-1 dari AWS Console.

### Langkah 2: Atur Security Group (Firewall AWS)
Buat 2 Security Group di VPC yang sama:
1. **`sg-gateway`** (pasang ke **EC2-1**):
   - Inbound TCP `22` (SSH) dari IP Anda (atau `0.0.0.0/0` sementara saat demo).
   - Inbound TCP `5000` (Custom TCP) dari `0.0.0.0/0` agar dashboard web bisa dibuka dari browser.
2. **`sg-shard`** (pasang ke **EC2-2, EC2-3, EC2-4**):
   - Inbound TCP `22` (SSH) dari IP Anda.
   - Inbound TCP `5001-5003` (Custom TCP) dengan **Source: `sg-gateway`** (bukan `0.0.0.0/0`), agar shard hanya bisa diakses oleh Gateway melalui jaringan internal VPC.

### Langkah 3: Clone Repo & Pasang Dependensi di Keempat EC2
SSH ke **masing-masing** dari 4 instance EC2 (`EC2-1`, `EC2-2`, `EC2-3`, `EC2-4`), lalu jalankan perintah yang sama:

```bash
sudo apt update && sudo apt install -y git python3-pip python3-venv
git clone https://github.com/ShifaAmara/PassChecker.git
cd PassChecker
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### Langkah 4: Jalankan Shard Node di EC2-2, EC2-3, dan EC2-4
Jalankan di background menggunakan `nohup` agar tetap hidup setelah sesi SSH ditutup.

**Di EC2-2 (Shard 0-5):**
```bash
cd ~/PassChecker && source venv/bin/activate
nohup python3 shard_node.py --port 5001 --file shard_0_5.txt > shard.log 2>&1 &
curl http://127.0.0.1:5001/health
```

**Di EC2-3 (Shard 6-A):**
```bash
cd ~/PassChecker && source venv/bin/activate
nohup python3 shard_node.py --port 5002 --file shard_6_A.txt > shard.log 2>&1 &
curl http://127.0.0.1:5002/health
```

**Di EC2-4 (Shard B-F):**
```bash
cd ~/PassChecker && source venv/bin/activate
nohup python3 shard_node.py --port 5003 --file shard_B_F.txt > shard.log 2>&1 &
curl http://127.0.0.1:5003/health
```

Pastikan perintah `curl` di tiap instance mengembalikan JSON `"status": "ONLINE"`.

### Langkah 5: Konfigurasi `.env` & Jalankan Gateway di EC2-1
Di **EC2-1**, salin `.env.example` menjadi `.env` lalu isi **Private IPv4** milik EC2-2, EC2-3, dan EC2-4:

```bash
cd ~/PassChecker
cp .env.example .env
nano .env
```

Isi file `.env` seperti berikut (ganti IP dengan Private IPv4 masing-masing EC2 Shard):
```env
SHARD_1_URL=http://172.31.x.x:5001
SHARD_2_URL=http://172.31.y.y:5002
SHARD_3_URL=http://172.31.z.z:5003
GATEWAY_PORT=5000
SHARD_TIMEOUT=2.5
```

Lalu jalankan Gateway:
```bash
source venv/bin/activate
nohup python3 gateway.py > gateway.log 2>&1 &
```

### Langkah 6: Verifikasi, Uji Batch & Demo Fault-Tolerance
1. Buka browser dan akses: `http://<PUBLIC_IP_EC2_1>:5000/cluster`
   - Pastikan badge atas bertuliskan **`3/3 NODE ONLINE`** dan mode berubah menjadi **`Terdistribusi / AWS EC2`**.
2. Buka tab **Cek Sandi (`/`)** dan uji kata sandi `password` (`BOCOR`) vs sandi unik (`AMAN`).
3. Buka tab **Uji Batch (`/batch`)**, klik **Muat 55 Contoh**, lalu **Jalankan Uji Batch** untuk melihat perbandingan kecepatan **Paralel vs Sekuensial**.
4. **Demo Fault-Tolerance**:
   - SSH ke EC2-3 dan matikan proses shard: `pkill -f shard_node.py`
   - Refresh halaman `/cluster`: `Shard 6-A` otomatis berubah menjadi **`OFFLINE`**, sedangkan `Shard 0-5` dan `Shard B-F` tetap **`ONLINE`**.
   - Jalankan ulang uji batch di `/batch`: sandi pada Shard 1 dan Shard 3 tetap diperiksa normal tanpa membuat Gateway crash.

---

## Troubleshooting Singkat
- **Node berstatus `OFFLINE` di halaman `/cluster`**:
  1. Periksa log pada instance shard terkait: `cat ~/PassChecker/shard.log`.
  2. Pastikan alamat di `.env` EC2-1 memakai **Private IPv4** (bukan `127.0.0.1`) dan tidak ada salah port (`5001`, `5002`, `5003`).
  3. Pastikan Inbound Rule pada `sg-shard` mengizinkan port `5001-5003` dari `sg-gateway`.
- **Catatan `http://` vs `https://` pada Web Crypto API**:
  - Browser hanya mengaktifkan `crypto.subtle.digest` pada `https://` atau `http://localhost`. Jika diakses via `http://<PUBLIC_IP_EC2_1>:5000`, aplikasi otomatis memakai fallback SHA-1 berbasis JavaScript di browser sehingga semua fitur tetap berjalan. Untuk memakai Web Crypto API native di domain publik, pasang reverse proxy Nginx + TLS (HTTPS).
- **Menghentikan server background di EC2**:
  - Jalankan `pkill -f gateway.py` di EC2-1 atau `pkill -f shard_node.py` di instance shard.
