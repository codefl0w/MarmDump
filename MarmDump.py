#!/usr/bin/env python3
"""
MarmDump.py

Extractor / verifier for Marmalade SDK DTRZ .dz resource archives.

Usage:
    python MarmDump.py --input path/to/res.dz --output extracted/
    python MarmDump.py -i res.dz -o out
    python MarmDump.py -i res.dz --list
    python MarmDump.py -i res.dz --dry-run
    python MarmDump.py -i res.dz -o out --manifest out/manifest.json
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import lzma
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


class MarmDumpError(Exception):
    pass


@dataclass
class DTRZEntry:
    index: int
    name: str
    directory: str
    path: str

    offset: int
    declared_compressed_size: int
    uncompressed_size: int
    uncompressed_size_2: int
    flags: int

    dir_index_raw: int
    name_index: int
    parent_index: int


@dataclass
class DTRZArchive:
    input_path: Path
    version: int
    file_count: int
    directory_count: int
    marker_a: int
    marker_b: int
    names: list[str]
    directories: list[str]
    entries: list[DTRZEntry]


@dataclass
class LZMAHeader:
    prop: int
    lc: int
    lp: int
    pb: int
    dict_size: int
    unpacked_size: int


@dataclass
class DecompressedEntry:
    data: bytes
    actual_offset: int
    consumed_size: int
    unused_size: int
    offset_adjustment: int
    decoder: str


def read_c_string(data: bytes, pos: int) -> tuple[str, int]:
    try:
        end = data.index(b"\x00", pos)
    except ValueError as exc:
        raise MarmDumpError(f"Unterminated string at offset 0x{pos:X}") from exc

    raw = data[pos:end]

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("latin1")

    return text, end + 1


def join_archive_path(directory: str, name: str) -> str:
    directory = directory.replace("\\", "/").strip("/")
    name = name.replace("\\", "/").strip("/")

    if directory:
        return f"{directory}/{name}"

    return name


def parse_lzma_alone_header(
    buf: bytes,
    pos: int,
    expected_unpacked_size: int | None = None,
) -> LZMAHeader:
    """
    LZMA-Alone header:

        byte 0      properties
        bytes 1-4   dictionary size, little-endian uint32
        bytes 5-12  uncompressed size, little-endian uint64

    The compressed payload starts at pos + 13.
    """

    if pos < 0 or pos + 13 > len(buf):
        raise MarmDumpError(f"LZMA-Alone header out of range at 0x{pos:X}")

    prop = buf[pos]

    if prop >= 9 * 5 * 5:
        raise MarmDumpError(f"Invalid LZMA properties byte 0x{prop:02X} at 0x{pos:X}")

    lc = prop % 9
    rem = prop // 9
    lp = rem % 5
    pb = rem // 5

    if lc > 8 or lp > 4 or pb > 4:
        raise MarmDumpError(
            f"Invalid LZMA lc/lp/pb at 0x{pos:X}: lc={lc}, lp={lp}, pb={pb}"
        )

    dict_size = struct.unpack_from("<I", buf, pos + 1)[0]
    unpacked_size = struct.unpack_from("<Q", buf, pos + 5)[0]

    if dict_size == 0:
        raise MarmDumpError(f"Invalid LZMA dictionary size 0 at 0x{pos:X}")

    if dict_size > 0x40000000:
        raise MarmDumpError(
            f"Suspiciously large LZMA dictionary size 0x{dict_size:X} at 0x{pos:X}"
        )

    if expected_unpacked_size is not None:
        if unpacked_size not in (expected_unpacked_size, 0xFFFFFFFFFFFFFFFF):
            raise MarmDumpError(
                f"LZMA unpacked-size mismatch at 0x{pos:X}: "
                f"header={unpacked_size}, metadata={expected_unpacked_size}"
            )

    return LZMAHeader(
        prop=prop,
        lc=lc,
        lp=lp,
        pb=pb,
        dict_size=dict_size,
        unpacked_size=unpacked_size,
    )


def is_valid_lzma_alone_header(
    buf: bytes,
    pos: int,
    expected_unpacked_size: int | None = None,
) -> bool:
    try:
        parse_lzma_alone_header(buf, pos, expected_unpacked_size)
        return True
    except MarmDumpError:
        return False


def parse_dtrz(path: Path) -> tuple[DTRZArchive, bytes]:
    data = path.read_bytes()

    if len(data) < 9:
        raise MarmDumpError("File too small to be a DTRZ archive")

    if data[:4] != b"DTRZ":
        raise MarmDumpError(f"Invalid magic: expected DTRZ, got {data[:4]!r}")

    file_count = struct.unpack_from("<H", data, 4)[0]
    version = struct.unpack_from("<H", data, 6)[0]

    if file_count <= 0:
        raise MarmDumpError("Archive reports zero files")

    pos = 9

    names: list[str] = []

    for _ in range(file_count):
        name, pos = read_c_string(data, pos)
        names.append(name)

    directories: list[str] = []

    while True:
        if pos >= len(data):
            raise MarmDumpError("Reached EOF while reading directory table")

        directory, pos = read_c_string(data, pos)
        directories.append(directory)

        ref_table_pos = pos
        ref_table_size = file_count * 6

        if ref_table_pos + ref_table_size > len(data):
            continue

        probe_count = min(file_count, 64)
        plausible = True

        for i in range(probe_count):
            d_raw, n_idx, parent_idx = struct.unpack_from(
                "<HHH",
                data,
                ref_table_pos + i * 6,
            )

            if n_idx != i:
                plausible = False
                break

            if d_raw > len(directories):
                plausible = False
                break

            if parent_idx != 0xFFFF and parent_idx >= file_count:
                plausible = False
                break

        if plausible:
            break

    ref_table_pos = pos
    pos += file_count * 6

    if pos + 4 > len(data):
        raise MarmDumpError("Missing metadata header after reference table")

    marker_a, marker_b = struct.unpack_from("<HH", data, pos)
    pos += 4

    if marker_b != file_count:
        raise MarmDumpError(
            f"Metadata count mismatch: expected {file_count}, got {marker_b}"
        )

    meta_table_pos = pos
    meta_table_size = file_count * 16

    if meta_table_pos + meta_table_size > len(data):
        raise MarmDumpError("Metadata table extends beyond EOF")

    raw_meta: list[tuple[int, int, int, int]] = []

    for i in range(file_count):
        off, usize, usize2, flags = struct.unpack_from(
            "<IIII",
            data,
            meta_table_pos + i * 16,
        )
        raw_meta.append((off, usize, usize2, flags))

    offsets = [m[0] for m in raw_meta]

    for off in offsets:
        if off <= 0 or off >= len(data):
            raise MarmDumpError(f"Invalid payload offset: 0x{off:X}")

    if offsets != sorted(offsets):
        raise MarmDumpError("Payload offsets are not sorted")

    entries: list[DTRZEntry] = []

    for i, (off, usize, usize2, flags) in enumerate(raw_meta):
        next_off = raw_meta[i + 1][0] if i + 1 < file_count else len(data)
        declared_compressed_size = next_off - off

        if declared_compressed_size <= 0:
            raise MarmDumpError(
                f"Entry {i} has invalid compressed size {declared_compressed_size}"
            )

        d_raw, name_index, parent_index = struct.unpack_from(
            "<HHH",
            data,
            ref_table_pos + i * 6,
        )

        if name_index >= len(names):
            raise MarmDumpError(
                f"Entry {i} references invalid name index {name_index}"
            )

        if d_raw > len(directories):
            raise MarmDumpError(
                f"Entry {i} references invalid directory index {d_raw}"
            )

        directory = directories[d_raw - 1] if d_raw > 0 else ""
        name = names[name_index]
        rel_path = join_archive_path(directory, name)

        entries.append(
            DTRZEntry(
                index=i,
                name=name,
                directory=directory,
                path=rel_path,
                offset=off,
                declared_compressed_size=declared_compressed_size,
                uncompressed_size=usize,
                uncompressed_size_2=usize2,
                flags=flags,
                dir_index_raw=d_raw,
                name_index=name_index,
                parent_index=parent_index,
            )
        )

    archive = DTRZArchive(
        input_path=path,
        version=version,
        file_count=file_count,
        directory_count=len(directories),
        marker_a=marker_a,
        marker_b=marker_b,
        names=names,
        directories=directories,
        entries=entries,
    )

    return archive, data


def safe_output_path(output_root: Path, archive_path: str) -> Path:
    archive_path = archive_path.replace("\\", "/")

    if archive_path.startswith("/"):
        raise MarmDumpError(f"Unsafe absolute archive path: {archive_path}")

    parts: list[str] = []

    for part in archive_path.split("/"):
        if part in ("", "."):
            continue

        if part == "..":
            raise MarmDumpError(f"Unsafe traversal archive path: {archive_path}")

        if ":" in part:
            raise MarmDumpError(f"Unsafe archive path component: {archive_path}")

        parts.append(part)

    if not parts:
        raise MarmDumpError("Empty output path generated")

    candidate = output_root.joinpath(*parts)

    root_resolved = output_root.resolve()
    candidate_parent_resolved = candidate.parent.resolve()

    try:
        candidate_parent_resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise MarmDumpError(f"Output path escapes output root: {archive_path}") from exc

    return candidate


def try_decode_format_alone(
    archive_data: bytes,
    offset: int,
    expected_uncompressed_size: int,
    max_compressed_size: int,
) -> DecompressedEntry:
    source = archive_data[offset : offset + max_compressed_size]

    if len(source) < 13:
        raise MarmDumpError(f"LZMA source too small at offset 0x{offset:X}")

    dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)

    try:
        out = dec.decompress(source)
    except lzma.LZMAError as exc:
        raise MarmDumpError(f"FORMAT_ALONE decode failed: {exc}") from exc

    if len(out) != expected_uncompressed_size:
        raise MarmDumpError(
            f"FORMAT_ALONE size mismatch: expected {expected_uncompressed_size}, got {len(out)}"
        )

    consumed_size = len(source) - len(dec.unused_data)

    return DecompressedEntry(
        data=out,
        actual_offset=offset,
        consumed_size=consumed_size,
        unused_size=len(dec.unused_data),
        offset_adjustment=0,
        decoder="format-alone",
    )


def try_decode_raw_lzma1_after_alone_header(
    archive_data: bytes,
    offset: int,
    expected_uncompressed_size: int,
    max_compressed_size: int,
) -> DecompressedEntry:
    header = parse_lzma_alone_header(
        archive_data,
        offset,
        expected_unpacked_size=expected_uncompressed_size,
    )

    source_start = offset + 13
    source_end = min(len(archive_data), offset + max_compressed_size)

    if source_start >= source_end:
        raise MarmDumpError(f"No raw LZMA1 payload after header at 0x{offset:X}")

    source = archive_data[source_start:source_end]

    filters = [
        {
            "id": lzma.FILTER_LZMA1,
            "dict_size": header.dict_size,
            "lc": header.lc,
            "lp": header.lp,
            "pb": header.pb,
        }
    ]

    dec = lzma.LZMADecompressor(
        format=lzma.FORMAT_RAW,
        filters=filters,
    )

    try:
        out = dec.decompress(source, max_length=expected_uncompressed_size)
    except lzma.LZMAError as exc:
        raise MarmDumpError(
            f"RAW LZMA1 decode failed: {exc}; "
            f"lc={header.lc}, lp={header.lp}, pb={header.pb}, dict=0x{header.dict_size:X}"
        ) from exc

    if len(out) != expected_uncompressed_size:
        raise MarmDumpError(
            f"RAW LZMA1 size mismatch: expected {expected_uncompressed_size}, got {len(out)}"
        )

    consumed_raw = len(source) - len(dec.unused_data)
    consumed_total = 13 + consumed_raw

    return DecompressedEntry(
        data=out,
        actual_offset=offset,
        consumed_size=consumed_total,
        unused_size=len(dec.unused_data),
        offset_adjustment=0,
        decoder="raw-lzma1",
    )


def decompress_lzma_payload(
    archive_data: bytes,
    offset: int,
    expected_uncompressed_size: int,
    max_compressed_size: int,
) -> DecompressedEntry:
    """
    Decode one DTRZ payload.

    Order:
        1. Try Python's normal FORMAT_ALONE decoder.
        2. If rejected, manually parse the 13-byte LZMA-Alone header and decode
           the following bytes as raw LZMA1.

    The raw path is required for Marmalade archives that use a valid LZMA-Alone
    header but are rejected by some liblzma builds.
    """

    errors: list[str] = []

    try:
        return try_decode_format_alone(
            archive_data,
            offset,
            expected_uncompressed_size,
            max_compressed_size,
        )
    except MarmDumpError as exc:
        errors.append(str(exc))

    try:
        return try_decode_raw_lzma1_after_alone_header(
            archive_data,
            offset,
            expected_uncompressed_size,
            max_compressed_size,
        )
    except MarmDumpError as exc:
        errors.append(str(exc))

    header = archive_data[offset : offset + 32].hex(" ")

    raise MarmDumpError(
        f"Could not decode LZMA payload at 0x{offset:X}; "
        f"header={header}; "
        f"errors={' | '.join(errors)}"
    )


def decompress_entry(
    archive_data: bytes,
    entry: DTRZEntry,
    *,
    recovery_scan: int = 64,
) -> DecompressedEntry:
    primary_offset = entry.offset

    try:
        return decompress_lzma_payload(
            archive_data,
            primary_offset,
            entry.uncompressed_size,
            entry.declared_compressed_size,
        )
    except MarmDumpError as primary_exc:
        primary_error = primary_exc

    candidates: list[int] = []

    start = max(0, primary_offset - recovery_scan)
    end = min(len(archive_data) - 13, primary_offset + recovery_scan)

    for pos in range(start, end + 1):
        if pos == primary_offset:
            continue

        if is_valid_lzma_alone_header(
            archive_data,
            pos,
            entry.uncompressed_size,
        ):
            candidates.append(pos)

    for candidate_offset in candidates:
        candidate_max_size = entry.declared_compressed_size - (
            candidate_offset - primary_offset
        )

        if candidate_max_size <= 13:
            continue

        try:
            result = decompress_lzma_payload(
                archive_data,
                candidate_offset,
                entry.uncompressed_size,
                candidate_max_size,
            )
            result.offset_adjustment = candidate_offset - primary_offset
            return result
        except MarmDumpError:
            continue

    header = archive_data[primary_offset : primary_offset + 32].hex(" ")

    raise MarmDumpError(
        f"Entry {entry.index} failed LZMA decompression: {entry.path}; "
        f"metadata_offset=0x{entry.offset:X}; "
        f"declared_csize={entry.declared_compressed_size}; "
        f"usize={entry.uncompressed_size}; "
        f"header={header}; "
        f"primary_error={primary_error}"
    )


def detect_file_type(blob: bytes) -> str:
    if blob.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"

    if blob.startswith(b"\x7FELF"):
        return "elf"

    if blob.startswith(b"M3G"):
        return "m3g"

    if blob.startswith(b"PK\x03\x04"):
        return "zip"

    if blob.startswith(b"DDS "):
        return "dds"

    if blob.startswith(b"RIFF") and len(blob) >= 12:
        return "riff"

    if len(blob) == 0:
        return "empty"

    return "binary"


def list_entries(
    archive: DTRZArchive,
    *,
    check_headers: bool = False,
    archive_data: bytes | None = None,
) -> None:
    print(f"Input: {archive.input_path}")
    print("Magic: DTRZ")
    print(f"Version: {archive.version}")
    print(f"Files: {archive.file_count}")
    print(f"Directories: {archive.directory_count}")
    print(f"Marker A: 0x{archive.marker_a:04X}")
    print(f"Marker B: {archive.marker_b}")
    print()

    for entry in archive.entries:
        header_status = ""

        if check_headers:
            if archive_data is None:
                raise MarmDumpError("Internal error: missing archive data")

            ok = is_valid_lzma_alone_header(
                archive_data,
                entry.offset,
                entry.uncompressed_size,
            )
            header_status = "  lzma=yes" if ok else "  lzma=no"

        print(
            f"{entry.index:04d}  "
            f"off=0x{entry.offset:08X}  "
            f"decl_csize={entry.declared_compressed_size:8d}  "
            f"usize={entry.uncompressed_size:8d}  "
            f"flags=0x{entry.flags:08X}"
            f"{header_status}  "
            f"{entry.path}"
        )


def extract_entries(
    archive: DTRZArchive,
    archive_data: bytes,
    output_root: Path,
    *,
    overwrite: bool = False,
    dry_run: bool = False,
    verbose: bool = False,
    hash_output: bool = False,
    recovery_scan: int = 64,
) -> list[dict[str, object]]:
    manifest: list[dict[str, object]] = []

    total_uncompressed = 0
    skipped = 0
    recovered_offsets = 0

    if not dry_run:
        output_root.mkdir(parents=True, exist_ok=True)

    for entry in archive.entries:
        result = decompress_entry(
            archive_data,
            entry,
            recovery_scan=recovery_scan,
        )

        payload = result.data
        total_uncompressed += len(payload)

        if result.offset_adjustment != 0:
            recovered_offsets += 1

        out_path = safe_output_path(output_root, entry.path)

        status = "verified" if dry_run else "written"

        if not dry_run:
            if out_path.exists() and not overwrite:
                status = "skipped"
                skipped += 1
            else:
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_bytes(payload)

        sha256 = hashlib.sha256(payload).hexdigest() if hash_output else ""

        row = {
            "index": entry.index,
            "path": entry.path,
            "output_path": "" if dry_run else str(out_path),
            "metadata_offset": entry.offset,
            "actual_offset": result.actual_offset,
            "offset_adjustment": result.offset_adjustment,
            "declared_compressed_size": entry.declared_compressed_size,
            "actual_compressed_stream_size": result.consumed_size,
            "uncompressed_size": entry.uncompressed_size,
            "flags": entry.flags,
            "type": detect_file_type(payload),
            "decoder": result.decoder,
            "sha256": sha256,
            "status": status,
        }

        manifest.append(row)

        if verbose:
            adjustment = ""
            if result.offset_adjustment:
                adjustment = f" offset_adjust={result.offset_adjustment:+d}"

            print(
                f"{status:8s} "
                f"idx={entry.index:04d} "
                f"usize={entry.uncompressed_size:8d} "
                f"cstream={result.consumed_size:8d} "
                f"type={row['type']:7s} "
                f"decoder={result.decoder:12s}"
                f"{adjustment}  "
                f"{entry.path}"
            )

    action = "Verified" if dry_run else "Extracted"

    print(
        f"{action} {archive.file_count} files; "
        f"skipped {skipped}; "
        f"recovered_offsets {recovered_offsets}; "
        f"uncompressed bytes {total_uncompressed}"
    )

    return manifest


def write_manifest(
    manifest_path: Path,
    manifest: list[dict[str, object]],
    *,
    fmt: str,
) -> None:
    manifest_path.parent.mkdir(parents=True, exist_ok=True)

    if fmt == "json":
        manifest_path.write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        return

    if fmt == "csv":
        if not manifest:
            manifest_path.write_text("", encoding="utf-8")
            return

        with manifest_path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=list(manifest[0].keys()))
            writer.writeheader()
            writer.writerows(manifest)

        return

    raise MarmDumpError(f"Unsupported manifest format: {fmt}")


def build_list_manifest(archive: DTRZArchive) -> list[dict[str, object]]:
    return [
        {
            "index": e.index,
            "path": e.path,
            "output_path": "",
            "metadata_offset": e.offset,
            "actual_offset": "",
            "offset_adjustment": "",
            "declared_compressed_size": e.declared_compressed_size,
            "actual_compressed_stream_size": "",
            "uncompressed_size": e.uncompressed_size,
            "flags": e.flags,
            "type": "",
            "decoder": "",
            "sha256": "",
            "status": "listed",
        }
        for e in archive.entries
    ]


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="MarmDump.py",
        description="Extract Marmalade SDK DTRZ .dz resource archives.",
    )

    parser.add_argument(
        "-i",
        "--input",
        required=True,
        type=Path,
        help="Input .dz / DTRZ archive path.",
    )

    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=Path("res_extracted"),
        help="Output directory. Default: res_extracted",
    )

    parser.add_argument(
        "--list",
        action="store_true",
        help="List archive contents.",
    )

    parser.add_argument(
        "--check-headers",
        action="store_true",
        help="When listing, check whether each metadata offset starts with a plausible LZMA-Alone header.",
    )

    parser.add_argument(
        "--extract",
        action="store_true",
        help="Extract even when --list is also specified.",
    )

    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Decompress and verify all entries without writing files.",
    )

    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Overwrite existing output files.",
    )

    parser.add_argument(
        "--manifest",
        type=Path,
        help="Optional manifest output path.",
    )

    parser.add_argument(
        "--manifest-format",
        choices=("json", "csv"),
        default="json",
        help="Manifest format. Default: json",
    )

    parser.add_argument(
        "--hash",
        action="store_true",
        help="Include SHA-256 hashes of decompressed files in the manifest.",
    )

    parser.add_argument(
        "--recovery-scan",
        type=int,
        default=64,
        help="Bytes before/after metadata offset to scan for LZMA header if exact offset fails. Default: 64",
    )

    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Print each processed file.",
    )

    return parser


def main(argv: Iterable[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        if not args.input.exists():
            raise MarmDumpError(f"Input does not exist: {args.input}")

        if not args.input.is_file():
            raise MarmDumpError(f"Input is not a file: {args.input}")

        if args.recovery_scan < 0:
            raise MarmDumpError("--recovery-scan must be >= 0")

        archive, archive_data = parse_dtrz(args.input)

        if args.list:
            list_entries(
                archive,
                check_headers=args.check_headers,
                archive_data=archive_data,
            )

        should_extract = args.extract or args.dry_run or not args.list

        manifest: list[dict[str, object]] = []

        if should_extract:
            manifest = extract_entries(
                archive,
                archive_data,
                args.output,
                overwrite=args.overwrite,
                dry_run=args.dry_run,
                verbose=args.verbose,
                hash_output=args.hash,
                recovery_scan=args.recovery_scan,
            )

        if args.manifest:
            if not manifest:
                manifest = build_list_manifest(archive)

            write_manifest(
                args.manifest,
                manifest,
                fmt=args.manifest_format,
            )

            print(f"Wrote manifest: {args.manifest}")

        return 0

    except MarmDumpError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())