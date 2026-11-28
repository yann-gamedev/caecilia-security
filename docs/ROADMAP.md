# Roadmap wrapper JSON — taksonomi dan prioritas

Status: sebagian sudah terpasang. `caecilia.py` (orchestrator CLI), `triage.py`,
`static_audit.py`, `nmap_wrapper.py` dan `exploit_test.py` sudah ada; tabel di bawah
adalah rencana wrapper tambahan yang belum dibuat. Sumber dipin dan lisensi dicatat
pada [INTEGRATIONS.md](INTEGRATIONS.md). Acuan katalog Hackingtool:
`c3a858990f1f772e5c59f10c51f1a7aeb888ef23`.

## 1. Taksonomi yang benar-benar ada

Hackingtool menggabungkan collection Python dan tambahan/overlay YAML melalui
`src/hackingtool/cli.py`. Kategori bukan jaminan keamanan. Information Gathering
juga memuat pemindai aktif dan Xerosploit; Reverse Engineering juga memuat GDB.
Tidak ada kategori top-level bernama Static Scanning/SAST pada revisi ini.

| Kelompok kebutuhan kita | Lokasi upstream | Contoh nyata | Penyaringan |
|---|---|---|---|
| Information Gathering | `src/hackingtool/tools/information_gathering.py`; `catalog/information_gathering.yaml` | Nmap, Subfinder, Amass, theHarvester, httpx, dnsx, SecretFinder, Gitleaks, TruffleHog | Pisahkan discovery via penyedia publik, query DNS, probing HTTP dan pemindaian port. Semuanya tidak otomatis offline/pasif. |
| Reverse Engineering | `src/hackingtool/tools/reverse_engineering.py`; `catalog/reverse_engineering.yaml` | Androguard, Apk2Gold, JadX, Ghidra, Radare2; tambahan apktool, GDB, binutils | Pilih parsing/disassembly/decompile saja. Tolak debugger execution, rebuild/install APK dan script arbitrer. |
| Static Scanning (pengelompokan kita) | Information Gathering; `tools/cloud_security.py`, `catalog/cloud_security.yaml`; `tools/mobile_security.py` | Gitleaks, TruffleHog, SecretFinder, Trivy, Checkov, MobSF | Local-only, no verification credentials, no update DB/pull image otomatis; MobSF static-only. |
| Metadata pendukung | `src/hackingtool/catalog/forensics.yaml` | Binwalk, ExifTool, Volatility 3 | Hanya inventory/header/metadata. Tanpa extraction otomatis, write metadata atau proses live. |

`catalog/...` di tabel relatif terhadap `src/hackingtool/`. `file` muncul dalam
contoh binutils tetapi bukan bagian paket GNU binutils. Crackmes.one dan Malware
Unicorn RE101 merupakan referensi belajar, bukan backend wrapper.
Semgrep tidak ditemukan dalam katalog Hackingtool yang ditinjau; rekomendasinya
berasal dari Claude-BugHunter `skills/bug-bounty/SKILL.md`, bukan atribusi palsu
ke Hackingtool.

## 2. Wrapper prioritas

Nama modul di bawah adalah usulan. Status seluruh baris: **belum dibuat**, kecuali
subset readelf/checksec yang sudah dipakai `triage.py` dan Nmap yang sudah ada.
Tidak ada dependency atau installer baru dari roadmap ini.

| Prioritas | Wrapper / backend | Fase | Bukti JSON yang dinormalisasi | Batas wajib |
|---|---|---|---|---|
| P1 | `gitleaks.py` / Gitleaks | Analyze | rule, file:line, commit locator, redacted candidate, skipped files | Scan repo/history lokal berizin; redaction sebelum raw output ditulis; tanpa upload |
| P1 | `semgrep.py` / Semgrep, tambahan dari Claude-BugHunter | Analyze | rule, source/sink trace jika benar-benar diberikan engine, lokasi, fix hint | Rules lokal dipin; tanpa fetch rules/telemetry; trace tidak otomatis berarti exploitability |
| P1 | `binutils.py` / objdump, nm, readelf | Dissect/Analyze | sections, symbols, references, disassembly ranges | Fixed argument allowlist, timeout/output cap; tanpa sample execution; perluas subset triage yang ada |
| P1 | `checkov.py` / Checkov | Analyze/Improve | resource/config locator, policy, remediation invariant | IaC lokal saja; nonaktifkan download modul/integrasi eksternal; bukan pemeriksaan akun cloud |
| P1 | `jadx.py` / JadX | Dissect/Analyze | classes, methods, references dan unresolved/decompile errors | APK/DEX offline; JDK dipercaya; scratch output; no app install/run |
| P1 | `apktool.py` / apktool decode | Dissect | decoded manifest, permissions, components, resource locators | Decode saja; tanpa rebuild/sign/install; limit hasil ekstraksi dan no-follow path |
| P2 | `radare.py` / Radare2 static | Analyze | function/address index, xrefs, bounded disassembly | JSON commands dipin; tanpa `-d`, shell, plugin/user script arbitrer |
| P2 | `ghidra.py` / Ghidra headless | Analyze | provider-backed functions, pseudocode, call/reference evidence | Script ekspor milik proyek saja; timeout/resource cap; tanpa debug/target execution |
| P2 | `androguard.py` / Androguard | Dissect/Analyze | DEX/manifest declarations, method refs, call candidates | Parsing lokal; tidak menganggap call graph lengkap atau manifest membuktikan exposure runtime |
| P2 | `trivy.py` / Trivy | Analyze/Improve | package/advisory identity, installed version, IaC policy | Filesystem/artefak image lokal; DB offline dipin dengan tanggal; tanpa pull/update/remote service |
| P2 | `secretfinder.py` / SecretFinder concepts | Analyze | lokasi secret-shaped JS dan indikator endpoint | File lokal saja, tanpa fetch URL; redaction dan cap; evaluasi duplikasi dengan static_audit sebelum dibuat |
| P2 | `trufflehog.py` / TruffleHog | Analyze | detector, locator, redacted candidate | Verification credentials harus off; local-only; tidak menyimpan secret dalam log tool |
| P2 | `exiftool.py` / ExifTool | Dissect | metadata berizin, offsets/tags | Read-only args; tolak assignment/strip/write; PII tetap sensitif |
| P2 | `binwalk.py` / Binwalk | Dissect | signature offsets dan region candidates | Inventory saja; tanpa extraction/helper execution; decompression bukan default |
| P3 | `mobsf.py` / MobSF static | Analyze | manifest/code candidates, artifact hash, analyzer version | Instance lokal terisolasi; tanpa dynamic analyzer, public upload atau device access |
| P3 | `passive_recon.py` / Subfinder, Amass passive, selected theHarvester | Dissect | domain/provider/source/time provenance, unverified ownership | Network opt-in + scope; query provider publik tetap kontak pihak ketiga; tanpa brute force/takeover |
| P3 | `dns.py` / dnsx atau resolver native | Dissect | query, response, TTL, resolver provenance | DNS adalah network aktif; scope/rate cap wajib; jangan auto-query seluruh temuan |
| P3 | `httpx.py` / httpx | Dissect/Test | status/header metadata, timing, failure class | HTTP aktif meski read-only; dry-run + scope, redirect off, tanpa crawl/fuzz/credential use |

Dahulukan Gitleaks/Semgrep/binutils untuk nilai tambahan dibanding regex lokal.
Jangan membangun wrapper duplikat bila kemampuan native/stdlb yang sudah ada
cukup. Backend REA opsional (`ilspycmd`/managed, Electron/ASAR, WASM, firmware)
masuk antrean setelah adapter P1 terbukti; ini perluasan dari REA, bukan klaim
bahwa semua format sudah didukung oleh triage.

## 3. Orchestrator utama (dibuat)

`caecilia.py analyze <path>` adalah antarmuka CLI utama. Isinya kecil dan sengaja
tidak pintar:

| Aspek | Status | Bukti / batas |
|---|---|---|
| Menjalankan `tools/triage.py` + `tools/static_audit.py` sebagai child process | **Selesai** | `caecilia.py`; exit code dan envelope dibaca per tool |
| Validasi kontrak envelope 10 field | **Selesai** | field mismatch dilaporkan sebagai `ERROR`, bukan ditebak |
| Snapshot konsol gabungan (status, metrics, findings, next steps, pointers) | **Selesai** | fixed-width text; `rich` sengaja tidak dipakai agar kontrak stdlib-only tetap |
| Target direktori satu level, cap 10 artefak, id unik per artefak | **Selesai** | ID berindeks sebelum nama: aman dari tabrakan normalisasi, nama dasar sama, dan truncation |
| Phase state machine + gate antar-fase | **Completed** | `core/workflow.py`: pending → Dissect → Analyze → completed; incomplete/cap/error memblokir Analyze |
| `get-evidence <target-id> <ref>` | **Completed** | Locator raw, baris +/-5, JSON index/Pointer; batas baca/output dan containment path |
| State Ledger dan riwayat audit | **Completed** | `ledger.json` atomik, lock eksklusif, workspace unik per run; laporan lama tidak ditimpa |
| Fase 3 (Improve) dan Phase 4 (Test) dalam satu alur | **Completed** | `submit-improve`/`submit-test`: ingest artefak + verdict ke run yang ada; CLI tidak mengeksekusi patch/PoC |
| Mode PCAP/timeline/mobile-bundle | **Belum** | tetap rencana, lihat tabel di atas |

**M4 — Completed** untuk state machine Dissect/Analyze, evidence drill-down,
ledger riwayat, dan ingest Improve/Test (`improve_complete` → `test_complete`).
Verdict adalah asersi submitter; status ini bukan klaim eksekusi empat fase
otomatis, validasi patch, atau sandbox OS.

`analyze` tidak membaca raw report atau menjalankan target. `get-evidence`
hanya membaca blok raw yang dipilih: maksimum scan teks 8 MiB, JSON 1 MiB,
output 16 KiB. Path traversal, symlink/junction, selector hilang/ambigu ditolak.
Default latest run; `--run` memilih histori; tanpa ledger membaca laporan legacy.

Tiap run menulis `runs/<run-id>/<artifact-id>/reports/`; pointer envelope tetap
relatif ke target dalam workspace run. Laporan legacy tidak disentuh. Ledger
mencatat timestamp, fase, status, exit code dan state; lock menolak writer
bersamaan. Ledger rusak tidak di-reset, run interrupted tidak dihapus. Batas ledger 16 MiB
terpisah dari JSON evidence; kapasitas penuh menolak run baru tanpa menghapus
histori. Prefix scan tak lengkap memblokir gate. `--artifact` memilih ID triage
majemuk dalam run yang sama; selector JSON lama bertitik tetap didukung. Detail
pemulihan stale lock dan batas containment: README, State Ledger.

### M5 — Completed: Test sandbox (`sandbox/`)

Fondasi tersedia: [DESIGN-SANDBOX.md](DESIGN-SANDBOX.md), image runner minimal
Python/GCC/Node, wrapper observasi terbatas, dan `python -m core.sandbox` untuk
menyiapkan `run_sandbox.sh` dari PoC terarsip. Network none (loopback kontainer
saja), bind read-only, non-root, resource cap, timeout 20 s + watchdog host 30 s.
Tidak ada `docker run` otomatis, perubahan ledger/verdict, atau eksekusi PoC/patch.
Analis melaporkan validasi Linux berhasil menahan fork bomb dan menjalankan PoC
buffer overflow secara terisolasi (2026-11-28). M5 foundation **Completed** berdasarkan
validasi analis; log runtime tidak diimpor ke ledger. Otomasi patch tetap pekerjaan lanjutan. Ingest log diferensial kini tersedia melalui
`submit-runtime`; status `verified` berarti kontrak log analis terpenuhi, bukan
attestation eksekusi. Lihat [DESIGN-RUNTIME.md](DESIGN-RUNTIME.md).

### M6 — Completed (Markdown): Report renderer (`core/report.py`)

`python caecilia.py generate-report <target-id> --run <run-id>` menyusun ringkasan
Markdown dari ledger dan envelope run terpilih, plus AI analysis yang hash-nya
terverifikasi. Minimal Dissect/Analyze selesai; Improve/Test opsional dan ditandai
absen bila belum disubmit. Output `final_report_<run-id>.md` eksklusif (tidak
menimpa histori). Verdict LLM tetap klaim; status verifikasi `needs_validation`.
Tidak mengeksekusi PoC/patch atau membaca konfigurasi API. PDF ditunda.
Desain, batas trust dan semantik verdict: [DESIGN-RENDERER.md](DESIGN-RENDERER.md).

### M7 — Completed: CI gate

`.github/workflows/caecilia-scan.yml` menjalankan gate static audit root Git HEAD
serta regresi; `tools/install-hook.py` memasang hook staged-only opt-in. High/Critical
memblokir, scan error/incomplete fail closed, baseline fixture hanya exact hash
beralasan. [DESIGN-CI.md](DESIGN-CI.md) memuat batas cakupan, keamanan PR, dan cara
pasang/dry-run. GitHub Actions remote belum dijalankan dari environment lokal.

## 4. Syarat penerimaan setiap wrapper

1. Turunkan dari `BaseSecurityTool`; sepuluh field envelope dan lima field
   finding tidak berubah. Scalar counters, coverage gaps dan pointer saja di
   stdout. Raw sensitif disimpan lokal dan tidak pernah masuk Git.
2. Temukan executable terpasang dan rekam versi; jangan install/update atau
   menjalankan menu Hackingtool. Lisensi tiap backend diperiksa tersendiri.
3. Input dianggap hostile. Validasi path, opsi, symlink, ukuran, timeout,
   jumlah record dan output bytes. External parser berjalan read-only dengan
   scratch terisolasi; tanpa shell, target script atau user plugin arbitrer.
4. Local parsing tidak menambah egress. Mode network butuh scope gate bersama,
   dry run default dan eksekusi eksplisit; setiap hop redirect tetap di scope.
5. Bedakan no-hit, incomplete, unsupported, dependency missing dan failed.
   Rule priority bukan severity; control candidate bukan proteksi terbukti.
6. Uji fixture benign, candidate, malformed, cap, symlink/path traversal,
   redaction, dependency missing dan timeout. Sertakan positive/negative control.
7. Phase 4 tetap non-destruktif. Tidak boleh menambahkan exploit/payload,
   credential verification, mutasi remote atau target execution otomatis.

## 5. Sengaja tidak diintegrasikan

- Xerosploit/MITM, phishing, malware/RAT/C2, persistence, brute force credential,
  DoS, privilege escalation dan post-exploitation.
- Nuclei default templates, SQLmap, XSStrike, directory fuzzing dan takeover
  execution. Nama `nuclei.py` pada dokumen lama bukan komitmen integrasi aktif.
- Pipeline recon Hackingtool lengkap: default menggabungkan Subfinder, httpx
  dan Nuclei; label recon tidak membuat seluruh pipeline pasif.
- Frida/Objection, live GDB, APK rebuild/sign/install dan pemanggilan command
  katalog arbitrer. Kebutuhan dinamis hanya boleh jadi rencana terpisah dengan
  otorisasi dan sandbox OS; bukan bagian iterasi ini.

## 6. Publikasi perubahan

Setelah batch signifikan tervalidasi: `git status`, `git add .`, periksa staged
paths, `git commit -m "feat: <ringkasan spesifik>"`, `git push origin main`.
Hentikan jika test gagal, ada konflik atau file sensitif. Jangan force-push.
Cocokkan hash remote setelah push; jangan menyatakan sukses dari exit yang gagal.
