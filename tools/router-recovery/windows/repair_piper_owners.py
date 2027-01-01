#!/usr/bin/env python3

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import struct
from pathlib import Path

HOST_KEY = "SHA256:Fq/NGdt2ctmSGs6hXI5Y6Dnz19S2y+H8AgN0X9eh1c8"
DIRS = [
    "/",
    "/data",
    "/data/models",
    "/data/models/piper",
    "/usr",
    "/usr/local",
    "/usr/local/share",
    "/usr/local/share/licenses",
    "/usr/local/share/licenses/piper",
    "/usr/local/share/gadnet",
]
FILES = [
    "/usr/local/share/licenses/piper/COPYING",
    "/usr/local/share/gadnet/piper-voices.json",
    "/usr/local/share/gadnet/piper-runtime.conf",
] + [
    "/data/models/piper/" + name + ".MODEL_CARD"
    for name in (
        "pl_PL-darkman-medium",
        "pl_PL-gosia-medium",
        "pl_PL-mc_speech-medium",
        "en_US-lessac-medium",
    )
]


def crc32c(seed: int, data: bytes) -> int:
    crc = seed
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return crc & 0xFFFFFFFF


def u16(data, offset):
    return struct.unpack_from("<H", data, offset)[0]


def u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


class Ext4:
    def __init__(self, stream, offset=0):
        self.stream, self.offset = stream, offset
        sb = self.read(1024, 1024)
        if u16(sb, 56) != 0xEF53:
            raise ValueError("Not an ext4 filesystem")
        self.uuid = sb[104:120].hex()
        self.block_size = 1024 << u32(sb, 24)
        self.inode_size = u16(sb, 88)
        self.inodes_per_group = u32(sb, 40)
        self.incompat = u32(sb, 96)
        if not u32(sb, 100) & 0x400:
            raise ValueError("Metadata checksums are required")
        if crc32c(0xFFFFFFFF, sb[:1020]) != u32(sb, 1020):
            raise ValueError("Superblock checksum mismatch")
        if self.incompat & 4 or not u16(sb, 58) & 1:
            raise ValueError(
                "Filesystem is not clean; journal recovery is required first"
            )
        if self.inode_size < 256 or self.block_size not in (1024, 2048, 4096):
            raise ValueError("Unsupported ext4 geometry")
        self.desc_size = max(32, u16(sb, 254)) if self.incompat & 0x80 else 32
        self.seed = (
            u32(sb, 624) if self.incompat & 0x2000 else crc32c(0xFFFFFFFF, sb[104:120])
        )

    def read(self, offset, size):
        absolute = self.offset + offset
        aligned = absolute // 512 * 512
        count = (absolute - aligned + size + 511) // 512 * 512
        self.stream.seek(aligned)
        data = self.stream.read(count)
        if len(data) != count:
            raise ValueError("Short device read")
        return data[absolute - aligned : absolute - aligned + size]

    def inode_offset(self, number):
        group, index = divmod(number - 1, self.inodes_per_group)
        descriptor = self.read(
            (2 if self.block_size == 1024 else 1) * self.block_size
            + group * self.desc_size,
            self.desc_size,
        )
        table = u32(descriptor, 8)
        if self.desc_size >= 64:
            table |= u32(descriptor, 40) << 32
        return table * self.block_size + index * self.inode_size

    def checksum(self, number, inode):
        data = bytearray(inode)
        data[124:126] = b"\0\0"
        high = u16(data, 128) >= 4
        if high:
            data[130:132] = b"\0\0"
        seed = crc32c(self.seed, struct.pack("<I", number))
        seed = crc32c(seed, data[100:104])
        checksum = crc32c(seed, data)
        return checksum if high else checksum & 0xFFFF

    def inode(self, number):
        data = self.read(self.inode_offset(number), self.inode_size)
        expected = u16(data, 124)
        if u16(data, 128) >= 4:
            expected |= u16(data, 130) << 16
        if self.checksum(number, data) != expected:
            raise ValueError(f"Inode checksum mismatch: {number}")
        return data

    def extents(self, node, expected_depth=None):
        if u16(node, 0) != 0xF30A:
            raise ValueError("Unsupported extent header")
        count, maximum, depth = u16(node, 2), u16(node, 4), u16(node, 6)
        if count > maximum or 12 + count * 12 > len(node) or depth > 5:
            raise ValueError("Invalid extent geometry")
        if expected_depth is not None and depth != expected_depth:
            raise ValueError("Invalid extent depth")
        for i in range(count):
            at = 12 + i * 12
            logical = u32(node, at)
            if depth:
                block = u32(node, at + 4) | (u16(node, at + 8) << 32)
                yield from self.extents(
                    self.read(block * self.block_size, self.block_size), depth - 1
                )
            else:
                length = u16(node, at + 4)
                if not length or length > 32768:
                    raise ValueError("Unwritten or empty extent")
                physical = u32(node, at + 8) | (u16(node, at + 6) << 32)
                yield logical, physical, length

    def content(self, inode):
        size = u32(inode, 4) | (u32(inode, 108) << 32)
        if size > 2 * 1024 * 1024 or not u32(inode, 32) & 0x80000:
            raise ValueError("Unsupported file layout")
        data = bytearray(size)
        for logical, physical, length in self.extents(inode[40:100]):
            start = logical * self.block_size
            count = min(length * self.block_size, size - start)
            if count > 0:
                data[start : start + count] = self.read(
                    physical * self.block_size, count
                )
        return bytes(data)

    def lookup(self, path):
        number = 2
        for name in path.strip("/").split("/") if path != "/" else []:
            inode = self.inode(number)
            if u16(inode, 0) & 0xF000 != 0x4000:
                raise ValueError("Non-directory or symlink in target path")
            data = self.content(inode)
            found = None
            pos = 0
            while pos + 8 <= len(data):
                child, length, name_size = (
                    u32(data, pos),
                    u16(data, pos + 4),
                    data[pos + 6],
                )
                if length < 8 or length % 4 or pos + length > len(data):
                    raise ValueError("Invalid directory entry")
                if child and data[pos + 8 : pos + 8 + name_size] == name.encode():
                    found = child
                    break
                pos += length
            if found is None:
                raise FileNotFoundError(path)
            number = found
        return number

    def plan(self, paths):
        edits, sectors = [], {}
        for path, directory in paths:
            try:
                number = self.lookup(path)
            except FileNotFoundError:
                if directory:
                    raise
                continue
            inode = bytearray(self.inode(number))
            uid = u16(inode, 2) | (u16(inode, 120) << 16)
            gid = u16(inode, 24) | (u16(inode, 122) << 16)
            mode = u16(inode, 0)
            if (uid, gid) == (0, 0):
                continue
            if (uid, gid) != (1000, 1000):
                raise ValueError(f"Unexpected owner for {path}: {uid}:{gid}")
            if mode & 0xF000 != (0x4000 if directory else 0x8000):
                raise ValueError(f"Unexpected inode type for {path}")
            for at in (2, 24, 120, 122):
                struct.pack_into("<H", inode, at, 0)
            struct.pack_into(
                "<H", inode, 0, (mode & 0xF000) | (0o755 if directory else 0o644)
            )
            checksum = self.checksum(number, inode)
            struct.pack_into("<H", inode, 124, checksum & 0xFFFF)
            if u16(inode, 128) >= 4:
                struct.pack_into("<H", inode, 130, checksum >> 16)
            offset = self.inode_offset(number)
            sector_offset = offset // 512 * 512
            if offset + len(inode) > sector_offset + 512:
                raise ValueError("Inode crosses sector boundary")
            if sector_offset not in sectors:
                old = self.read(sector_offset, 512)
                sectors[sector_offset] = [old, bytearray(old)]
            sectors[sector_offset][1][
                offset - sector_offset : offset - sector_offset + len(inode)
            ] = inode
            edits.append(
                {
                    "path": path,
                    "inode": number,
                    "before": f"{uid}:{gid}",
                    "after": "0:0",
                }
            )
        return {
            "filesystem_uuid": self.uuid,
            "partition_offset": self.offset,
            "edits": edits,
            "sectors": [
                {"offset": offset, "before": old.hex(), "after": bytes(new).hex()}
                for offset, (old, new) in sorted(sectors.items())
            ],
        }


def apply_plan(stream, plan):
    for sector in plan["sectors"]:
        stream.seek(plan["partition_offset"] + sector["offset"])
        if stream.read(512).hex() != sector["before"]:
            raise ValueError("Device changed since inspection; refusing repair")
    for sector in plan["sectors"]:
        stream.seek(plan["partition_offset"] + sector["offset"])
        if stream.write(bytes.fromhex(sector["after"])) != 512:
            raise OSError("Short sector write; use saved preimages for recovery")
    stream.flush()
    os.fsync(stream.fileno())
    for sector in plan["sectors"]:
        stream.seek(plan["partition_offset"] + sector["offset"])
        if stream.read(512).hex() != sector["after"]:
            raise OSError("Repair readback mismatch")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--device", required=True)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    if args.device.lower() != r"\\.\physicaldrive2":
        raise ValueError("This recovery is pinned to SD card PhysicalDrive2")
    with open(args.device, "r+b" if args.apply else "rb", buffering=0) as stream:
        mbr = stream.read(512)
        if mbr[510:512] != b"\x55\xaa" or mbr[466] != 0x83:
            raise ValueError("Expected Linux second MBR partition")
        offset = u32(mbr, 470) * 512
        fs = Ext4(stream, offset)
        key = fs.content(
            fs.inode(fs.lookup("/etc/ssh/ssh_host_ed25519_key.pub"))
        ).split()
        fingerprint = "SHA256:" + base64.b64encode(
            hashlib.sha256(base64.b64decode(key[1])).digest()
        ).decode().rstrip("=")
        if fingerprint != HOST_KEY:
            raise ValueError("Router host key mismatch; wrong card")
        plan = fs.plan([(p, True) for p in DIRS] + [(p, False) for p in FILES])
        plan["host_key"] = fingerprint
        if args.apply:
            saved = json.loads(args.plan.read_text())
            if plan != saved:
                raise ValueError("Repair differs from the reviewed plan")
            apply_plan(stream, plan)
            check = Ext4(stream, offset).plan(
                [(p, True) for p in DIRS] + [(p, False) for p in FILES]
            )
            if check["edits"]:
                raise ValueError("Owners did not verify after repair")
            print("Verified repaired owners, inode checksums and sector readback.")
        else:
            with args.plan.open("x", encoding="utf-8") as backup:
                backup.write(json.dumps(plan, indent=2) + "\n")
        print(
            json.dumps(
                {
                    "filesystem_uuid": fs.uuid,
                    "edits": plan["edits"],
                    "sectors": len(plan["sectors"]),
                },
                indent=2,
            )
        )


if __name__ == "__main__":
    main()
