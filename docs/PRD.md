# PRD — caecilia-security

- **Status:** Draft v0.1 (brainstorming)
- **Owner:** Chris
- **Last updated:** 2026-11-28

---

## 1. Ringkasan

`caecilia-security` adalah kerangka kerja (framework) analisis keamanan yang dikendalikan LLM, menggunakan arsitektur 4-fase **REA**: **Dissect → Analyze → Improve → Test**. Tujuannya menjembatani alur kerja keamanan dari lapisan **Web** hingga **Native/Mobile** dalam satu pipeline yang konsisten, dengan LLM sebagai "analis" yang mengorkestrasi tools CLI melalui *wrapper* Python berformat output seragam.

Framework ini **bukan** scanner otomatis tanpa pengawasan, melainkan *copilot* untuk riset keamanan: tools yang mengerjakan pekerjaan berat (parsing, ekstraksi, disassembly), LLM yang menalar dan memutuskan langkah berikutnya.

## 2. Masalah yang diselesaikan

- Output tools keamanan mentah (strings, r2, nmap) terlalu panjang & *noisy* untuk dinalar LLM secara langsung → boros konteks, menurunkan akurasi.
- Alur kerja RE/pentest tersebar di banyak tools dengan format output berbeda-beda → sulit dirantai (chaining) secara terprogram.
- Validasi temuan sering tidak terstandar → sulit membedakan temuan nyata dari *false positive*.

## 3. Pengguna sasaran

- Mahasiswa / praktisi keamanan yang belajar RE & vulnerability research.
- Developer yang ingin mengaudit artefak milik sendiri (binary, APK, app Node.js) sebelum rilis.

## 4. Tujuan (Goals)

1. Pipeline konsisten dari artefak → temuan → PoC → rekomendasi perbaikan.
2. Output setiap tool dinormalisasi ke **satu skema JSON** yang hemat-konteks untuk LLM.
3. Fase Test menghasilkan PoC **non-destruktif** yang membuktikan *reachability* kerentanan, bukan merusak target.
4. Setiap temuan dapat diaudit: ada jejak tool, perintah, dan artefak bukti.

## 5. Bukan tujuan (Non-goals)

- **Bukan** untuk menyerang sistem/aset pihak lain tanpa izin. Hanya target yang kamu miliki atau yang secara eksplisit diizinkan.
- Bukan untuk mengembangkan malware, persistence, exploit senjata, atau C2.
- Bukan pengganti auditor manusia — LLM mengusulkan, manusia memverifikasi.
- (v0.1) Bukan untuk firmware/IoT skala besar — itu ditunda ke fase lanjut.

## 6. Ruang lingkup artefak (v0.1)

| Lapisan | Contoh artefak | Tools inti |
|---|---|---|
| Web | source Node.js/PHP, bundle JS, metadata HTTP berizin | static_audit; wrapper httpx read-only direncanakan, tanpa template eksploitasi |
| Native | ELF/PE, library `.so`/`.dll` | Radare2, Ghidra (headless), checksec |
| Mobile | APK | JADX, apktool |
| Jaringan | host/port di lab sendiri | Nmap |

## 7. Fitur inti — 4 fase REA

1. **Dissect** — triage otomatis: identifikasi tipe/format, metadata, hash, strings terkategorisasi, imports, embedded files. Output: *artifact fingerprint* JSON.
2. **Analyze** — analisis mendalam dipandu LLM: decompile, telusuri sink/source, petakan permukaan serangan, rumuskan hipotesis kerentanan.
3. **Improve** — invariant keamanan, patch minimum pada titik keputusan tepercaya, risiko kompatibilitas, kontrol kompensasi, dan uji regresi positif/negatif untuk setiap temuan terkonfirmasi (DESIGN §7).
4. **Test** — validasi hipotesis dengan PoC non-destruktif di sandbox; tandai temuan sebagai `confirmed` / `unconfirmed`.

## 8. Metrik keberhasilan

- **Akurasi:** pada artefak fixture dengan *known planted vulns*, framework menemukan ≥ X% bug yang ditanam (recall) dengan false-positive rate terukur (precision).
- **Efisiensi konteks:** ringkasan fase Dissect sebuah target rata-rata ≤ N token, dengan detail penuh tetap dapat diambil on-demand.
- **Reproduksibilitas:** setiap PoC dapat dijalankan ulang dari jejak yang tersimpan.

## 9. Batasan etis & legal (mengikat)

- Target harus berada di `/rea-workspace` dan dinyatakan milik/berizin.
- Fase Test hanya berjalan di sandbox terisolasi, tanpa callback ke host eksternal.
- Semua aksi dicatat; tidak ada mode yang mematikan logging aksi sendiri.
