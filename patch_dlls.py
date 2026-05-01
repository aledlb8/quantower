#!/usr/bin/env python3
"""
Patch the two DLLs used by the challenge:

    python patch_dlls.py TradingPlatform.BusinessLayer.dll AuthenticodeExaminer.dll

The patcher is intentionally conservative. It only writes a patch when the
target bytes match the known original bytes. If bytes already match the patched
form, the patch is skipped. After any write, the PE checksum is recalculated.
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path


def hx(text: str) -> bytes:
    return bytes.fromhex(" ".join(text.split()))


def nops(count: int) -> bytes:
    return b"\x00" * count


@dataclass(frozen=True)
class Patch:
    name: str
    offset: int
    original: bytes
    patched: bytes

    def __post_init__(self) -> None:
        if len(self.original) != len(self.patched):
            raise ValueError(f"{self.name}: original and patched lengths differ")


PATCHES = [
    Patch(
        name="metadata guard no-op, method token 0x06000004",
        offset=0x2AF,
        original=hx(
            """
            02 28 01 00 00 06 03 28 01 00 00 06 28 08 00 00
            0A 2C 06 16 28 09 00 00 0A 02 28 02 00 00 06 03
            28 02 00 00 06 28 08 00 00 0A 2C 06 16 28 09 00
            00 0A 2A
            """
        ),
        patched=bytes([0x2B, 0x30]) + nops(0x30) + bytes([0x2A]),
    ),
    Patch(
        name="signature exit wrapper no-op, method token 0x06000005",
        offset=0x2E3,
        original=hx("02 28 06 00 00 06 2D 06 16 28 09 00 00 0A 2A"),
        patched=bytes([0x2B, 0x0C]) + nops(0x0C) + bytes([0x2A]),
    ),
    Patch(
        name="signature validator forced true, method token 0x06000006",
        offset=0x300,
        original=hx(
            """
            02 73 0A 00 00 0A 25 17 6F 0B 00 00 0A 0A 6F 0C
            00 00 0A 0B 02 28 0D 00 00 0A 28 67 25 00 06 28
            0E 00 00 0A 2C 35 06 2C 07 16 0C DD 6E 00 00 00
            07 7E 02 00 00 04 25 2D 17 26 7E 01 00 00 04 FE
            06 09 00 00 06 73 0F 00 00 0A 25 80 02 00 00 04
            28 05 00 00 2B 2D 3E 16 0C DE 43 06 2C 0C 06 20
            09 01 0B 80 2E 04 16 0C DE 34 07 7E 03 00 00 04
            25 2D 17 26 7E 01 00 00 04 FE 06 0A 00 00 06 73
            0F 00 00 0A 25 80 03 00 00 04 28 05 00 00 2B 2D
            04 16 0C DE 09 17 0C DE 05 26 16 0C DE 00 08 2A
            """
        ),
        patched=(
            hx("17 0C DD 97 00 00 00")
            + nops(0x90)
            + hx("DE 05 26 16 0C DE 00 08 2A")
        ),
    ),
    Patch(
        name="license dictionary miss falls through to ALLINONE_PACKAGE",
        offset=0x5C075,
        original=hx("2C 07"),
        patched=hx("26 00"),
    ),
]


AUTHENTICODE_PATCHES = [
    Patch(
        name="FileInspector.Validate always returns SignatureCheckResult.Valid",
        offset=0x101A,
        original=hx("02 7B 12 00 00 04 03 28 37 00 00 06 2A"),
        patched=hx("16 2B 09") + nops(9) + hx("2A"),
    )
]


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def pe_checksum_offset(data: bytes | bytearray) -> int:
    if len(data) < 0x100:
        raise ValueError("file is too small to be a PE")
    if data[0:2] != b"MZ":
        raise ValueError("missing MZ header")
    e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
    if e_lfanew + 4 + 20 + 0x44 > len(data):
        raise ValueError("PE header points outside file")
    if data[e_lfanew : e_lfanew + 4] != b"PE\0\0":
        raise ValueError("missing PE signature")
    optional_header = e_lfanew + 4 + 20
    return optional_header + 0x40


def compute_pe_checksum(data: bytes | bytearray) -> tuple[int, int]:
    checksum_offset = pe_checksum_offset(data)
    total = 0
    length = len(data)

    for index in range(0, length, 2):
        if checksum_offset <= index < checksum_offset + 4:
            word = 0
        elif index + 1 < length:
            word = data[index] | (data[index + 1] << 8)
        else:
            word = data[index]

        total = (total + word) & 0xFFFFFFFF
        total = (total & 0xFFFF) + (total >> 16)

    total = (total & 0xFFFF) + (total >> 16)
    total = (total + length) & 0xFFFFFFFF
    return total, checksum_offset


def update_pe_checksum(data: bytearray) -> tuple[int, int, int]:
    old_checksum_offset = pe_checksum_offset(data)
    old_checksum = int.from_bytes(
        data[old_checksum_offset : old_checksum_offset + 4], "little"
    )
    new_checksum, checksum_offset = compute_pe_checksum(data)
    data[checksum_offset : checksum_offset + 4] = new_checksum.to_bytes(4, "little")
    return old_checksum, new_checksum, checksum_offset


def backup_file(path: Path) -> Path:
    backup = path.with_name(path.name + ".bak")
    if not backup.exists():
        shutil.copy2(path, backup)
        print(f"  created backup: {backup}")
    else:
        print(f"  backup exists:  {backup}")
    return backup


def apply_patch_set(
    path: Path, patches: list[Patch], *, dry_run: bool, make_backup: bool
) -> bool:
    print(f"\n== {path}")
    if not path.exists():
        raise FileNotFoundError(path)

    data = bytearray(path.read_bytes())
    changed = False
    failures: list[str] = []

    for patch in patches:
        end = patch.offset + len(patch.original)
        current = bytes(data[patch.offset:end])
        if current == patch.patched:
            print(f"  already patched: {patch.name}")
            continue
        if current != patch.original:
            failures.append(
                f"{patch.name} at 0x{patch.offset:X}: unexpected bytes\n"
                f"    expected original: {patch.original.hex(' ').upper()}\n"
                f"    expected patched:  {patch.patched.hex(' ').upper()}\n"
                f"    found:             {current.hex(' ').upper()}"
            )
            continue

        print(f"  patching: {patch.name} at 0x{patch.offset:X}")
        data[patch.offset:end] = patch.patched
        changed = True

    if failures:
        raise RuntimeError("\n".join(failures))

    old_checksum, new_checksum, checksum_offset = update_pe_checksum(data)
    checksum_changed = old_checksum != new_checksum

    print(f"  sha256 before: {sha256(path)}")
    print(
        f"  PE checksum: 0x{old_checksum:08X} -> 0x{new_checksum:08X} "
        f"(field offset 0x{checksum_offset:X})"
    )

    if dry_run:
        print("  dry run: no file written")
        return changed or checksum_changed

    if changed or checksum_changed:
        if make_backup:
            backup_file(path)
        path.write_bytes(data)
        print(f"  wrote file: {path}")
        print(f"  sha256 after:  {sha256(path)}")
    else:
        print("  no changes needed")

    return changed or checksum_changed


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Patch TradingPlatform.BusinessLayer.dll and AuthenticodeExaminer.dll for the challenge."
    )
    parser.add_argument("tradingplatform_dll", type=Path, help="Path to TradingPlatform.BusinessLayer.dll")
    parser.add_argument(
        "authenticode_dll", type=Path, help="Path to AuthenticodeExaminer.dll"
    )
    parser.add_argument("--dry-run", action="store_true", help="Validate only")
    parser.add_argument(
        "--no-backup", action="store_true", help="Do not create .bak files"
    )
    args = parser.parse_args(argv)

    try:
        apply_patch_set(
            args.tradingplatform_dll,
            PATCHES,
            dry_run=args.dry_run,
            make_backup=not args.no_backup,
        )
        apply_patch_set(
            args.authenticode_dll,
            AUTHENTICODE_PATCHES,
            dry_run=args.dry_run,
            make_backup=not args.no_backup,
        )
    except Exception as exc:
        print(f"\nERROR: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))