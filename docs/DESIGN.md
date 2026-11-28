# DESIGN — caecilia-security

- **Status:** Draft v0.1 (brainstorming)
- **Last updated:** 2026-11-28

---

## 1. Prinsip desain

1. **LLM dapat peta + indeks + pointer, bukan seluruh wilayah.** Tool menyimpan output lengkap ke disk; LLM menerima ringkasan terstruktur + path untuk *drill-down*. Ini keputusan desain terpenting.
2. **Satu skema JSON untuk semua wrapper.** Setiap tool di `/tools` mengeluarkan amplop (envelope) yang sama, apa pun tool-nya.
3. **Tool mengerjakan pekerjaan deterministik; LLM menalar.** Parsing, ekstraksi, scoring dilakukan kode — bukan diserahkan ke LLM.
4. **Non-destruktif secara default.** Fase Test membuktikan *reachability & control*, lalu berhenti.

## 2. Struktur direktori

```
caecilia-security/
├── .agents/              # AGENT.md (kontrak) + SKILL.md (prosedur 4 fase)
├── docs/                 # PRD.md, DESIGN.md
├── tools/                # wrapper python per-tool (satu modul = satu tool)
│   ├── base.py           # kelas dasar + skema envelope + lifecycle
│   ├── scope.py          # gerbang otorisasi bersama
│   ├── triage.py         # Dissect: identitas/metadata/strings
│   ├── nmap_wrapper.py   # Dissect: permukaan jaringan
│   ├── static_audit.py   # Analyze: sweep secret/pola
│   ├── exploit_test.py   # Test: verifikasi non-destruktif
│   ├── fixtures/         # artefak uji deterministik
│   ├── radare.py, ghidra.py, jadx.py, apktool.py   # direncanakan
│   └── httpx.py, nuclei.py                          # direncanakan
├── rea-workspace/        # target (milik sendiri/berizin) + bukti + hasil
│   └── <target-id>/
│       ├── input/        # artefak asli (read-only)
│       ├── reports/      # envelope JSON + dump lengkap + extracted/ + patches/
│       └── poc/          # skrip PoC + bukti
├── core/                 # (direncanakan) orkestrasi 4 fase, manajemen konteks
└── sandbox/              # (direncanakan) definisi container/VM untuk fase Test
```

## 3. Pola wrapper tool (`/tools`)

Setiap wrapper:
- Menjalankan tool secara **non-interaktif** dengan output terstruktur bila ada (`-oX`/`-j`/`--json`).
- Menyimpan **output mentah lengkap** ke `reports/<tool>.raw` (atau nama stream yang lebih spesifik, mis. `strings.txt`, `metadata.txt`) dan **output terstruktur** ke `reports/<tool>.json`.
- Mengembalikan ke LLM hanya **envelope ringkas** (lihat §4): hitungan, highlight ber-skor, dan pointer ke file lengkap.
- Tidak pernah mem-pipe artefak untuk dieksekusi; artefak diperlakukan sebagai data tak-tepercaya (path sebagai argumen).

## 4. Skema JSON ternormalisasi (envelope)

```jsonc
{
  "tool": "radare2",
  "phase": "analyze",
  "target_id": "crackme-01",
  "status": "ok",                 // ok | partial | error
  "summary": "ELF64, NX on, 3 fungsi mencurigakan",
  "metrics": { "functions": 142, "strings": 1183 },
  "findings": [                   // sudah di-skor & dibatasi (top-N)
    {
      "id": "F-001",
      "kind": "dangerous_call",
      "detail": "strcpy pada buffer stack di sym.parse_input",
      "confidence": 0.7,
      "evidence_ref": "reports/radare2.json#functions[42]"
    }
  ],
  "artifacts": {                  // pointer ke detail penuh (tidak dibebankan ke konteks)
    "raw": "reports/radare2.raw",
    "structured": "reports/radare2.json"
  },
  "truncated": true,              // ada lebih banyak detail di file
  "next_suggestions": ["decompile sym.parse_input", "cek checksec"]
}
```

Prinsip hemat-konteks:
- **Kategorisasi + skoring strings** (lihat §5), bukan dump semua.
- **Budget per kategori** (mis. top 50), sisanya tetap di disk.
- **`truncated` + `artifacts`** memberi tahu LLM bahwa detail penuh tersedia untuk diambil.

## 5. Fase Dissect — triage hemat-noise

`triage.py` menghasilkan *artifact fingerprint*:
- **Identitas:** format (ELF/PE/APK/…), arsitektur (ELF machine), size, sha256.
- **Metadata (ELF, v0.1):** imports/exports, sections, segmen, mitigasi (readelf + checksec: NX/PIE/RELRO/canary), RPATH/RUNPATH. Output mentah → `reports/metadata.txt`.
- **Strings terkategorisasi**, bukan mentah:
  - `urls`, `paths`, `format_strings`, `commands`, `crypto_const`, `base64_blobs`
  - `secrets_suspected` (entropi tinggi / pola key)
  - `version_strings`, `error_messages`
  - setiap kategori dibatasi top-N berdasarkan skor relevansi; dump penuh → `reports/strings.txt`.
- **Embedded files** (binwalk), signing APK, dan packer/compiler: direncanakan.

## 6. Manajemen konteks (core)

- LLM bekerja di atas envelope; untuk detail memanggil `get_evidence(ref)` yang membaca file terstruktur.
- Riwayat fase disimpan sebagai state ringkas (`target_id`, temuan terkonfirmasi, hipotesis terbuka) agar antar-fase tidak membawa seluruh transkrip.

## 7. Catatan: fase "Improve" perlu dipertajam

"Improve" ambigu dalam konteks RE. Dua tafsir yang masuk akal:
- **(a) Remediation** — untuk tiap temuan terkonfirmasi, hasilkan rekomendasi hardening + contoh patch. Ini menambah nilai defensif dan membedakan framework dari sekadar scanner ofensif.
- **(b) Refinement** — loop yang mempertajam analisis (minta tool lebih dalam, kurangi false-positive) sebelum masuk Test.

Usulan: jadikan **(a) sebagai output utama** fase Improve, dan (b) sebagai loop internal Analyze. Dengan begitu urutan D→A→I→T tetap bermakna: temukan → pahami → sarankan perbaikan → buktikan.

## 8. Fase Test — model keamanan PoC

- Hanya target di `/rea-workspace` dengan penanda kepemilikan.
- Berjalan di **sandbox terisolasi** (container/VM), jaringan hanya loopback.
- PoC bersifat **idempoten**, memakai **file canary/marker**, tidak mengubah data target.
- Kriteria sukses: *proof of reachability & control*, lalu berhenti (lihat brainstorm poin 3).
- Setiap PoC + buktinya tersimpan di `poc/`; status temuan → `confirmed`.

## 9. Tech stack (v0.1)

- Python 3.11+ untuk wrapper & orkestrasi.
- Tools eksternal via subprocess (argumen, bukan shell string).
- Sandbox: Docker/Podman untuk Test; VirtualBox bila butuh OS penuh.
