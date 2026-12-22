"""Tests for large ZIP64 archives (issue #1: MemoryError from f.read())."""

import importlib.util
import struct
import tracemalloc
from pathlib import Path

from zip2hashcat.extractor import extract_hash, parse_zip

MAX_ZIPCRYPTO_DATA = 320 * 1024  # hashcat module_17200 MAX_DATA
BIG_SIZE = 64 * 1024 * 1024  # 64 MiB sparse entry, far above the hashcat cap
MOD_TIME = 0x5A3C
CRC32 = 0x11223344


def _load_test_extractor():
    spec = importlib.util.spec_from_file_location(
        "test_extractor_fixtures", Path(__file__).with_name("test_extractor.py")
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _build_sparse_zip64(path, data_size=BIG_SIZE):
    """Write a ZIP64 archive with one ZipCrypto entry of ``data_size`` bytes.

    The entry body is a hole (sparse file), so the fixture costs almost no
    disk space and almost no time to build.
    """
    fname = b"big.bin"
    flags = 0x0001  # encrypted
    method = 8  # deflate

    # Local file header (30 bytes) + filename, then the sparse entry body.
    local_header = struct.pack(
        "<IHHHHHIIIHH",
        0x04034B50, 45, flags, method, MOD_TIME, 0, CRC32,
        0xFFFFFFFF, 0xFFFFFFFF, len(fname), 0,
    )
    file_data_offset = 30 + len(fname)
    cd_offset = file_data_offset + data_size

    with open(path, "wb") as f:
        f.write(local_header + fname)
        # First 12 bytes are the ZipCrypto encryption header (zeros here).
        f.write(bytes(12))
        f.seek(cd_offset - 1)
        f.write(b"\x00")

        # Central directory entry with ZIP64 extra field (sizes + offset).
        extra = struct.pack("<HHQQQ", 0x0001, 24, 16 * 1024 * 1024, data_size, 0)
        cd = struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50, 45, 45, flags, method, MOD_TIME, 0, CRC32,
            0xFFFFFFFF, 0xFFFFFFFF, len(fname), len(extra), 0, 0, 0, 0, 0xFFFFFFFF,
        )
        cd += fname + extra
        f.write(cd)

        # ZIP64 end of central directory record (56 bytes) and locator.
        zip64_eocd_offset = cd_offset + len(cd)
        zip64_eocd = struct.pack(
            "<IQHHIIQQQQ",
            0x06064B50, 44, 45, 45, 0, 0, 1, 1, len(cd), cd_offset,
        )
        locator = struct.pack("<IIQI", 0x07064B50, 0, zip64_eocd_offset, 1)
        eocd = struct.pack(
            "<IHHHHIIH", 0x06054B50, 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0
        )
        f.write(zip64_eocd + locator + eocd)


def test_parse_zip_reads_large_zip64_metadata(tmp_path):
    zipf = tmp_path / "large.zip"
    _build_sparse_zip64(zipf)

    info = parse_zip(str(zipf))

    assert info.encryption_type == "zipcrypto"
    assert len(info.entries) == 1
    entry = info.entries[0]
    assert entry.filename == "big.bin"
    assert entry.compressed_size == BIG_SIZE
    assert entry.uncompressed_size == 16 * 1024 * 1024
    assert entry.file_data_offset == 30 + len("big.bin")


def test_extract_hash_does_not_load_large_archive(tmp_path):
    zipf = tmp_path / "large.zip"
    _build_sparse_zip64(zipf)

    tracemalloc.start()
    try:
        h, info = extract_hash(str(zipf))
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    # The whole file must never be read: only the central directory, headers
    # and the capped ZipCrypto prefix are kept in memory.
    assert peak < 16 * 1024 * 1024, f"peak memory {peak} bytes"
    assert info["hashcat_mode"] == 17200
    assert h.startswith("$pkzip$1*2*") and h.endswith("*$/pkzip$")

    fields = h[len("$pkzip$1*2*"):-len("*$/pkzip$")].split("*")
    assert fields[2] == format(BIG_SIZE, "x")  # CL is the real compressed size
    assert fields[8] == format(MAX_ZIPCRYPTO_DATA, "x")  # DL is capped
    assert len(fields[10]) == 2 * MAX_ZIPCRYPTO_DATA


def test_small_archive_keeps_full_entry_data(tmp_path):
    helpers = _load_test_extractor()
    content = b"small secret payload " * 4
    zipf = tmp_path / "small.zip"
    zipf.write_bytes(helpers._build_zipcrypto_zip([(content, "small.txt", True)], "test123"))

    h, _ = extract_hash(str(zipf))
    entry = parse_zip(str(zipf)).entries[0]
    fields = h[len("$pkzip$1*2*"):-len("*$/pkzip$")].split("*")
    assert int(fields[8], 16) == entry.compressed_size
    assert len(fields[10]) == 2 * entry.compressed_size
