"""Recover a small deleted regular file using an ext4 directory and journal, read-only."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import stat
import struct
from pathlib import Path, PurePosixPath

from dissect.extfs.c_ext import c_ext
from dissect.extfs.c_jdb2 import c_jdb2
from dissect.extfs.exceptions import Error as ExtFSError
from dissect.extfs.journal import DescriptorBlock, JDB2
from dissect.target import Target
from dissect.target.exceptions import Error as TargetError
from PIL import Image

INODE_EXTENTS = 0x80000
BIGALLOC = 0x200


def select_volume(image, parent, requested_index):
    target = Target.open(str(image))
    matches = []
    for index, volume in enumerate(target.volumes):
        if requested_index is not None and index != requested_index:
            continue
        fs = getattr(volume.fs, "extfs", None)
        if fs is None or fs.type != 4:
            continue
        try:
            directory = fs.get(parent)
        except FileNotFoundError:
            continue
        if directory.filetype == stat.S_IFDIR:
            matches.append((index, volume, fs, directory))
    if len(matches) != 1:
        choices = [(i, v.name) for i, v, _, _ in matches]
        raise ValueError(f"select the ext4 volume containing the parent directory with --volume-index; matches: {choices}")
    return matches[0]


def read_journal(fs, max_bytes):
    if not fs.sb.s_journal_inum:
        raise ValueError("external or absent ext4 journal")
    inode = fs.get_inode(fs.sb.s_journal_inum)
    if not fs.block_size <= inode.size <= max_bytes:
        raise ValueError(f"journal is {inode.size} bytes, exceeds selected bounds")
    with inode.open() as fh:
        raw = fh.read()
    journal = JDB2(io.BytesIO(raw))
    size = journal.block_size
    sb = journal.sb
    if size != fs.block_size or not 0 < sb.s_first < sb.s_maxlen <= len(raw) // size:
        raise ValueError("invalid journal geometry")
    views = {}
    tag_v3 = bool(sb.s_feature_incompat & c_jdb2.JBD2_FEATURE_INCOMPAT_CSUM_V3)
    wide = bool(sb.s_feature_incompat & c_jdb2.JBD2_FEATURE_INCOMPAT_64BIT)
    tag_size = 16 if tag_v3 else 12 if wide else 8
    for commit in journal.commits_all():
        stamp = (commit.ts, commit.sequence)
        for descriptor in commit.descriptors:
            if not isinstance(descriptor, DescriptorBlock):
                continue
            block_start = descriptor.journal_block * size
            desc = raw[block_start:block_start + size]
            offset, next_block = 12, descriptor.journal_block + 1
            tagged = []
            while offset + tag_size <= size:
                if tag_v3:
                    lo, flags, hi, _ = struct.unpack_from(">IIII", desc, offset)
                else:
                    lo, _, flags = struct.unpack_from(">IHH", desc, offset)
                    hi = struct.unpack_from(">I", desc, offset + 8)[0] if wide else 0
                if flags & ~15 or flags & c_jdb2.JBD2_FLAG_DELETED:
                    break
                offset += tag_size
                if not flags & c_jdb2.JBD2_FLAG_SAME_UUID:
                    if desc[offset:offset + 16] not in (sb.s_uuid, bytes(16)):
                        break
                    offset += 16
                if next_block >= sb.s_maxlen:
                    next_block = sb.s_first
                physical = (hi << 32) | lo
                if not 0 <= physical < fs.block_count:
                    break
                tagged.append((physical, next_block, flags))
                if flags & c_jdb2.JBD2_FLAG_LAST_TAG:
                    for p, block, tag_flags in tagged:
                        views.setdefault(p, []).append((stamp, block, tag_flags))
                    break
                next_block += 1
    return raw, views


def journal_block(raw, size, block, flags):
    data = raw[block * size:(block + 1) * size]
    if flags & c_jdb2.JBD2_FLAG_ESCAPE:
        data = struct.pack(">I", c_jdb2.JBD2_MAGIC_NUMBER) + data[4:]
    return data


def historical_names(fs, directory, raw, views, name):
    wanted = name.encode("utf-8")
    matches = []
    for physical, count in directory.dataruns():
        if physical is None:
            continue
        for block in range(physical, physical + count):
            for stamp, journal_index, flags in views.get(block, []):
                data = journal_block(raw, fs.block_size, journal_index, flags)
                offset = 0
                while offset + 8 <= len(data):
                    inum, rec_len, name_len, file_type = struct.unpack_from("<IHBB", data, offset)
                    if rec_len < 8 + name_len or rec_len % 4 or offset + rec_len > len(data):
                        break
                    if (0 < inum <= fs.sb.s_inodes_count and file_type in (0, 1)
                            and data[offset + 8:offset + 8 + name_len] == wanted):
                        matches.append((stamp, inum, block, journal_index))
                    offset += rec_len
    return matches


def group_pointer(group, prefix):
    lo = int(getattr(group, prefix + "_lo", getattr(group, prefix, 0)))
    return lo | (int(getattr(group, prefix + "_hi", 0)) << 32)


def read_extent_file(fs, record, max_bytes):
    size = (record.i_size_high << 32) | record.i_size_lo
    if not 0 < size <= max_bytes or not record.i_flags & INODE_EXTENTS:
        raise ValueError("historical inode exceeds file limit or lacks extents")
    extent = bytes(record.i_block)
    magic, count, capacity, depth = struct.unpack_from("<HHHH", extent)
    if magic != 0xF30A or depth or not 0 < count <= min(capacity, (len(extent) - 12) // 12):
        raise ValueError("only leaf extent roots are supported")
    stored = bytearray()
    ranges = []
    bitmap_cache = {}
    needed = (size + fs.block_size - 1) // fs.block_size
    first = fs.sb.s_first_data_block
    for index in range(count):
        logical, amount, high, low = struct.unpack_from("<IHHI", extent, 12 + index * 12)
        physical = (high << 32) | low
        if (logical != len(stored) // fs.block_size or not 0 < amount <= 32768
                or physical < first or physical + amount > fs.block_count
                or logical + amount > needed):
            raise ValueError("sparse, unwritten, excess, or invalid extent")
        for target in range(physical, physical + amount):
            group, bit = divmod(target - first, fs.sb.s_blocks_per_group)
            if group not in bitmap_cache:
                bitmap_block = group_pointer(fs._read_group_desc(group), "bg_block_bitmap")
                fs.fh.seek(bitmap_block * fs.block_size)
                bitmap_cache[group] = fs.fh.read(fs.block_size)
            bitmap = bitmap_cache[group]
            if bit // 8 >= len(bitmap) or bitmap[bit // 8] & (1 << (bit % 8)):
                raise ValueError("historical data block is currently allocated or bitmap unavailable")
        fs.fh.seek(physical * fs.block_size)
        data = fs.fh.read(amount * fs.block_size)
        if len(data) != amount * fs.block_size:
            raise ValueError("short read from historical extent")
        stored.extend(data)
        ranges.append({"logical_block": logical, "volume_block": physical, "blocks": amount})
    if len(stored) < size:
        raise ValueError("incomplete historical extents")
    return bytes(stored[:size]), ranges


def validate_content(blob, name):
    suffix = PurePosixPath(name).suffix.lower()
    formats = {".png": "PNG", ".jpg": "JPEG", ".jpeg": "JPEG", ".gif": "GIF", ".webp": "WEBP"}
    if suffix not in formats:
        return {"status": "structure_unverified"}
    with Image.open(io.BytesIO(blob)) as image:
        if image.format != formats[suffix]:
            raise ValueError("recovered image format differs from historical filename")
        fmt, size = image.format, image.size
        image.verify()
    with Image.open(io.BytesIO(blob)) as image:
        image.load()
    return {"status": "image_verified", "format": fmt, "dimensions": size}


def recover(image, deleted_path, volume_index=None, max_journal=128 * 1024**2, max_file=16 * 1024**2):
    path = PurePosixPath(deleted_path)
    if not path.is_absolute() or not path.name or ".." in path.parts or "\\" in deleted_path:
        raise ValueError("use an absolute volume-relative file path")
    index, volume, fs, directory = select_volume(image, str(path.parent), volume_index)
    if fs.sb.s_feature_ro_compat & BIGALLOC:
        raise ValueError("bigalloc ext4 is not supported")
    try:
        fs.get(str(path))
    except FileNotFoundError:
        pass
    else:
        raise ValueError("requested name still exists in the current directory")
    raw, views = read_journal(fs, max_journal)
    names = historical_names(fs, directory, raw, views, path.name)
    if not names:
        raise ValueError("requested name not found in a committed journal snapshot of this directory")
    dir_stamp, inum, dir_block, dir_journal = max(names)
    current = fs.get_inode(inum).inode
    group, slot = divmod(inum - 1, fs.sb.s_inodes_per_group)
    relative_block, offset = divmod(slot * fs.sb.s_inode_size, fs.block_size)
    table = group_pointer(fs._read_group_desc(group), "bg_inode_table") + relative_block
    records = []
    for stamp, journal_index, flags in views.get(table, []):
        hist = journal_block(raw, fs.block_size, journal_index, flags)
        record = c_ext.ext4_inode(io.BytesIO(hist[offset:offset + fs.sb.s_inode_size]))
        records.append((stamp, journal_index, record))
    generations = {record.i_generation for stamp, _, record in records if stamp == dir_stamp
                   and stat.S_ISREG(record.i_mode) and record.i_links_count and not record.i_dtime}
    if len(generations) != 1:
        raise ValueError("directory transaction does not uniquely identify the historical inode generation")
    generation = generations.pop()
    deleted = [record.i_dtime for stamp, _, record in records if stamp >= dir_stamp
               and record.i_generation == generation and not record.i_links_count and record.i_dtime]
    if current.i_generation == generation and not current.i_links_count and current.i_dtime:
        deleted.append(current.i_dtime)
    if not deleted:
        raise ValueError("no deletion record for the historical inode generation")
    deletion_time = min(deleted)
    for stamp, journal_index, record in sorted(records, key=lambda row: (row[0], row[1]), reverse=True):
        if (stamp[0].timestamp() > deletion_time + 1 or record.i_generation != generation
                or not record.i_links_count or record.i_dtime or not stat.S_ISREG(record.i_mode)
                or not record.i_size_lo and not record.i_size_high):
            continue
        data, extents = read_extent_file(fs, record, max_file)
        verification = validate_content(data, path.name)
        return data, {"image": str(image.resolve()), "volume_index": index, "volume": str(volume.name),
                      "filesystem_uuid": str(fs.uuid), "source_path": str(path),
                      "inode": inum, "directory_inode": directory.inum, "inode_generation": record.i_generation,
                      "deleted_at_epoch": deletion_time, "current_inode_generation": current.i_generation,
                      "directory_snapshot": {"transaction": dir_stamp[1],
                      "timestamp": dir_stamp[0].isoformat(), "volume_block": dir_block, "journal_block": dir_journal},
                      "inode_snapshot": {"transaction": stamp[1], "timestamp": stamp[0].isoformat(),
                      "volume_block": table, "journal_block": journal_index}, "extents": extents,
                      "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(), "content": verification}
    raise ValueError("no live historical inode snapshot of the same generation was found")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--img", type=Path, required=True)
    parser.add_argument("--path", required=True, help="Deleted file's volume-relative absolute path")
    parser.add_argument("--volume-index", type=int)
    parser.add_argument("--out", type=Path, required=True, help="New output file")
    parser.add_argument("--max-journal-mib", type=int, default=128)
    parser.add_argument("--max-file-mib", type=int, default=16)
    args = parser.parse_args()
    if (not 1 <= args.max_journal_mib <= 256 or not 1 <= args.max_file_mib <= 64
            or args.volume_index is not None and args.volume_index < 0):
        parser.error("invalid scan limits or volume index")
    receipt = args.out.with_name(args.out.name + ".recovery.json")
    if args.out.exists() or receipt.exists():
        parser.error("output data and receipt must both be new")
    try:
        data, report = recover(args.img, args.path, args.volume_index,
                               args.max_journal_mib * 1024**2, args.max_file_mib * 1024**2)
        report["output"] = str(args.out.resolve())
        with args.out.open("xb") as file:
            file.write(data)
        with receipt.open("x", encoding="utf-8", newline="\n") as file:
            json.dump(report, file, ensure_ascii=False, indent=2)
            file.write("\n")
        print(json.dumps(report, ensure_ascii=False, indent=2))
    except (OSError, ValueError, EOFError, ExtFSError, TargetError) as exc:
        parser.exit(1, f"Recovery failed: {exc}\n")


if __name__ == "__main__":
    main()
