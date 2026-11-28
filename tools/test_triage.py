"""Synthetic passive-parser checks. Run: python -m unittest tools.test_triage -v"""
import io
import json
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from tools import triage


def pe_fixture(plus=False, managed=True):
    data = bytearray(2048)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3c, 128)
    data[128:132] = b"PE\0\0"
    optional_size = 240 if plus else 224
    struct.pack_into("<HHIIIHH", data, 132, 0x8664 if plus else 0x14c, 1, 0, 0, 0, optional_size, 0x102)
    opt = 152
    struct.pack_into("<H", data, opt, 0x20b if plus else 0x10b)
    struct.pack_into("<I", data, opt + 16, 0x1000)
    struct.pack_into("<Q" if plus else "<I", data, opt + (24 if plus else 28), 0x400000)
    struct.pack_into("<I", data, opt + 60, 512)
    struct.pack_into("<HH", data, opt + 68, 3, 0x4140)
    directories = opt + (112 if plus else 96)
    struct.pack_into("<I", data, directories - 4, 16)
    section = opt + optional_size
    struct.pack_into("<8sIIII", data, section, b".text", 1536, 0x1000, 1536, 512)
    struct.pack_into("<I", data, section + 36, 0x60000020)
    # Import descriptor, terminating descriptor, library and two thunk entries.
    struct.pack_into("<II", data, directories + 8, 0x1200, 40)
    struct.pack_into("<IIIII", data, 1024, 0x1260, 0, 0, 0x1240, 0x1260)
    data[1088:1101] = b"KERNEL32.dll\0"
    if plus:
        struct.pack_into("<QQQ", data, 1120, 0x1280, (1 << 63) | 7, 0)
    else:
        struct.pack_into("<III", data, 1120, 0x1280, (1 << 31) | 7, 0)
    data[1152:1166] = b"\0\0ExitProcess\0"
    if managed:
        struct.pack_into("<II", data, directories + 14 * 8, 0x1000, 72)
        struct.pack_into("<IHHIIII", data, 512, 72, 2, 5, 0x1100, 128, 9, 0x06000001)
        root = 768
        data[root:root + 4] = b"BSJB"
        struct.pack_into("<I", data, root + 12, 12)
        data[root + 16:root + 28] = b"v4.0.30319\0\0"
        struct.pack_into("<HH", data, root + 28, 0, 1)
        struct.pack_into("<II", data, root + 32, 64, 8)
        data[root + 40:root + 44] = b"#~\0\0"
    return bytes(data)


def zip_fixture(entries):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries:
            archive.writestr(name, content)
    return stream.getvalue()


class TriageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def artifact(self, data, name="sample.bin"):
        path = self.root / name
        path.write_bytes(data)
        return path

    def run_tool(self, data, name="sample.bin", **kwargs):
        path = self.artifact(data, name)
        tool = triage.TriageTool(path, workspace=self.root / "workspace", **kwargs)
        with patch.object(triage, "run_command", side_effect=AssertionError("no artifact execution")):
            envelope = tool.run()
        envelope.validate()
        self.assertEqual(len(envelope.to_dict()), 10)
        self.assertLessEqual(len(envelope.metrics), 40)
        self.assertTrue(all(isinstance(value, (str, int, float, bool)) for value in envelope.metrics.values()))
        return tool, envelope

    def test_pe32_and_pe64_cli_imports(self):
        for plus in (False, True):
            with self.subTest(plus=plus):
                tool, envelope = self.run_tool(pe_fixture(plus))
                self.assertEqual(envelope.status, "ok")
                metrics = envelope.metrics
                self.assertEqual(metrics["pe_class"], "PE32+" if plus else "PE32")
                self.assertEqual(metrics["pe_import_dlls"], 1)
                self.assertEqual(metrics["pe_import_symbols"], 2)
                self.assertEqual(metrics["dotnet_metadata"], "root-observed")
                self.assertEqual(metrics["dotnet_streams"], 1)
                self.assertTrue(metrics["pe_aslr"] and metrics["pe_dep"] and metrics["pe_cfg"])
                metadata = json.loads((tool.reports_dir / "metadata.txt").read_text())
                self.assertEqual(metadata["cli"]["streams"][0]["name"], "#~")
                self.assertEqual(metadata["imports"][0]["symbols"], [{"name": "ExitProcess"}, {"ordinal": 7}])
                self.assertEqual(metadata["coverage"], "complete-within-scope")

    def test_pe_directory_count_exceeds_optional_header_capacity(self):
        for plus in (False, True):
            with self.subTest(plus=plus):
                data = bytearray(pe_fixture(plus))
                struct.pack_into("<I", data, 152 + (108 if plus else 92), 17)
                tool, envelope = self.run_tool(data)
                self.assertEqual(envelope.status, "partial")
                self.assertTrue(envelope.truncated)
                report = json.loads((tool.reports_dir / "metadata.txt").read_text())
                self.assertEqual(report["coverage"], "partial")
                self.assertIn("PE: data directory count exceeds optional-header capacity", report["warnings"])
                self.assertEqual(report["sections"], [])

    def test_native_pe_has_no_cli(self):
        _, envelope = self.run_tool(pe_fixture(managed=False))
        self.assertFalse(envelope.metrics["pe_cli_declared"])
        self.assertNotIn("dotnet_metadata", envelope.metrics)

    def test_malformed_pe_offsets_sizes_and_streams(self):
        changes = [(0x3c, "<I", 0xffffffff), (152 + 60, "<I", 1),
                   (152 + 224 + 12, "<I", 0x1100),  # directory RVAs unmappable
                   (512, "<I", 2), (768 + 12, "<I", 0xffffffff),
                   (768 + 30, "<H", 33), (768 + 32, "<I", 0xffffffff)]
        for offset, fmt, value in changes:
            with self.subTest(offset=offset):
                data = bytearray(pe_fixture())
                struct.pack_into(fmt, data, offset, value)
                tool, envelope = self.run_tool(data)
                self.assertEqual(envelope.status, "partial")
                self.assertTrue(envelope.truncated)
                report = json.loads((tool.reports_dir / "metadata.txt").read_text())
                self.assertEqual(report["coverage"], "partial")
                self.assertTrue(report["warnings"])

    def test_pe_inventory_caps_and_bad_streams(self):
        with patch.object(triage, "PE_MAX_SECTIONS", 0):
            _, envelope = self.run_tool(pe_fixture())
        self.assertEqual(envelope.status, "partial")
        with patch.object(triage, "PE_MAX_IMPORT_SYMBOLS", 1):
            _, envelope = self.run_tool(pe_fixture())
        self.assertEqual(envelope.status, "partial")
        self.assertEqual(envelope.metrics["pe_import_symbols"], 1)
        data = bytearray(pe_fixture())
        struct.pack_into("<H", data, 768 + 30, 2)
        struct.pack_into("<II", data, 768 + 44, 72, 8)
        data[768 + 52:768 + 56] = b"#~\0\0"
        _, envelope = self.run_tool(data)
        self.assertEqual(envelope.status, "partial")
        data[768 + 52:768 + 56] = b"#S\0\0"
        struct.pack_into("<I", data, 768 + 44, 64)
        _, envelope = self.run_tool(data)
        self.assertEqual(envelope.status, "partial")

    def test_pe_prefix_truncation(self):
        _, envelope = self.run_tool(pe_fixture(), max_bytes=200)
        self.assertEqual(envelope.status, "partial")
        self.assertTrue(envelope.truncated)

    def test_overlapping_rva_mapping_rejected(self):
        data = bytearray(pe_fixture())
        struct.pack_into("<H", data, 134, 2)
        data[416:456] = data[376:416]
        _, report, warnings = triage.inspect_pe(data)
        self.assertTrue(any("ambiguous RVA" in warning for warning in warnings))
        self.assertEqual(report["coverage"], "partial")

    def test_zip_package_hints_and_empty_zip(self):
        for name, members, expected in [
            ("app.dat", [("AndroidManifest.xml", b"not decoded"), ("classes.dex", b"dex")], "apk"),
            ("app.bin", [("Payload/Example.app/Info.plist", b"not decoded")], "ipa"),
            ("app.bin", [("META-INF/MANIFEST.MF", b"Main-Class: Example")], "jar"),
            ("app.jar", [("readme", b"not jar")], "zip"),
            ("empty.zip", [], "zip"),
        ]:
            with self.subTest(expected=expected):
                tool, envelope = self.run_tool(zip_fixture(members), name)
                self.assertEqual(envelope.status, "ok")
                self.assertEqual(envelope.metrics["archive_kind"], expected)
                self.assertEqual(envelope.metrics["archive_entries_listed"], len(members))
                self.assertIn(expected.upper().split()[0], envelope.summary)
                report = json.loads((tool.reports_dir / "metadata.txt").read_text())
                self.assertEqual(report["coverage"], "complete-within-scope")
                self.assertEqual(report["scope"], "ZIP central-directory declarations only; payload bytes and CRCs unverified")

    def test_zip_paths_links_duplicates_encryption(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            for name in ("../escape", "C:\\escape", "/escape", "safe/../../escape"):
                archive.writestr(name, b"never extracted")
            link = zipfile.ZipInfo("symlink")
            link.create_system = 3
            link.external_attr = 0o120777 << 16
            archive.writestr(link, "../../escape")
        data = bytearray(stream.getvalue())
        directory = data.index(b"PK\x01\x02")
        struct.pack_into("<H", data, directory + 8, 1)
        _, envelope = self.run_tool(data, "unsafe.zip")
        self.assertEqual(envelope.metrics["archive_unsafe_paths"], 4)
        self.assertEqual(envelope.metrics["archive_symlinks"], 1)
        self.assertEqual(envelope.metrics["archive_encrypted"], 1)
        self.assertFalse((self.root / "escape").exists())
        duplicate = bytearray(zip_fixture([("one", b"one"), ("two", b"two")]))
        directory = duplicate.index(b"PK\x01\x02")
        second = duplicate.index(b"PK\x01\x02", directory + 4)
        duplicate[second + 46:second + 49] = b"one"
        _, envelope = self.run_tool(duplicate, "duplicate.zip")
        self.assertEqual(envelope.metrics["archive_duplicates"], 1)

    def test_zip_malformed_directory_local_offset_and_zip64(self):
        original = zip_fixture([("safe", b"content")])
        end = original.rfind(b"PK\x05\x06")
        directory = original.index(b"PK\x01\x02")
        for offset, fmt, value in [(end + 16, "<I", 0xffffffff), (end + 10, "<H", 0xffff),
                                   (directory + 42, "<I", directory), (directory + 20, "<I", 0xfffffffe),
                                   (end + 4, "<H", 1)]:
            data = bytearray(original)
            struct.pack_into(fmt, data, offset, value)
            _, envelope = self.run_tool(data, "bad.zip")
            self.assertEqual(envelope.status, "partial")
            self.assertTrue(envelope.truncated)
        _, envelope = self.run_tool(original[:-5], "truncated.zip")
        self.assertEqual(envelope.status, "partial")

    def test_zip_inventory_caps(self):
        data = zip_fixture([("safe", b""), ("AndroidManifest.xml", b"")])
        with patch.object(triage, "ARCHIVE_MAX_ENTRIES", 1):
            tool, envelope = self.run_tool(data, "large.zip")
        self.assertEqual(envelope.status, "partial")
        self.assertEqual(envelope.metrics["archive_entries_listed"], 1)
        self.assertEqual(envelope.metrics["archive_entries_declared"], 2)
        self.assertEqual(envelope.metrics["archive_kind"], "zip")
        with patch.object(triage, "ARCHIVE_MAX_DIRECTORY_BYTES", 47):
            _, envelope = self.run_tool(data, "directory.zip")
        self.assertEqual(envelope.status, "partial")
        self.assertTrue(json.loads((tool.reports_dir / "metadata.txt").read_text())["warnings"])

    def test_short_malformed_parsers_do_not_crash(self):
        for length in range(128):
            metrics, report, warnings = triage.inspect_pe(b"MZ" + b"\xff" * length)
            self.assertTrue(warnings)
            self.assertEqual(report["coverage"], "partial")
        for data in (b"PK\x03\x04", b"PK\x05\x06" + b"\xff" * 20):
            _, envelope = self.run_tool(data, "bad.zip")
            self.assertEqual(envelope.status, "partial")

    def test_elf_behavior_and_metric_budget(self):
        output = """Class: ELF64
Type: DYN
Machine: Advanced Micro Devices X86-64
Entry point address: 0x1000
Number of program headers: 8
Number of section headers: 12
INTERP
GNU_STACK 0x0 0x0 0x0 0x0 0x0 RW
GNU_RELRO
(BIND_NOW)
(NEEDED)
__stack_chk_fail
"""
        path = self.artifact(b"\x7fELF" + b"\0" * 256, "elf")
        tool = triage.TriageTool(path, workspace=self.root / "workspace")
        with patch.object(triage, "locate_binary", side_effect=["readelf", None]), patch.object(
            triage, "run_command", return_value=(0, output, "", None)
        ) as command:
            envelope = tool.run()
        envelope.validate()
        self.assertEqual(envelope.status, "ok")
        self.assertEqual(len(envelope.to_dict()), 10)
        self.assertEqual(len(envelope.metrics), 35)
        self.assertEqual(envelope.metrics["nx"], "on")
        self.assertEqual(envelope.metrics["pie"], "on")
        self.assertEqual(envelope.metrics["relro"], "full")
        self.assertEqual(envelope.metrics["metadata_sources"], "readelf")
        self.assertEqual(command.call_args.args[0][1:-1], ["-h", "-l", "-S", "-d", "-W", "--dyn-syms"])

    def test_suggestions_do_not_request_install_or_input_extraction(self):
        suggestions = [item for values in triage.NEXT_BY_FORMAT.values() for item in values]
        self.assertFalse(any("install " in item or "into rea-workspace/<target-id>/input/" in item for item in suggestions))
        self.assertTrue(any("scratch" in item for item in triage.NEXT_BY_FORMAT["apk"]))


if __name__ == "__main__":
    unittest.main()
