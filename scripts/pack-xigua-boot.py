#!/usr/bin/env python3
"""Pack xigua v3 boot.img with an embedded UNXNFAT1 payload (self-contained, works with UniXNU 00f47f6).

Layout (verified byte-for-byte against the v1 on-device tested boot.img):
  Android boot header v4 (1584 bytes, page_size field = 0, ramdisk_size = 0)
  kernel @ file offset 4096 = gzip(shim + FD + UNXNFAT1_padded_4K) + dtb (gzip stream followed by raw FDT)
  shim = prebuilt/bootshim-mbox.bin (v1 on-device verified BootShim that writes the UNXNRDK1 ramdisk mailbox,
         FD_BASE=0xA7100000, FD_SIZE=0x300000, REQUIRES_KERNEL_HEADER=1; mailbox addr @ +0x130 = 0xA70FF000,
         image_size @ +0x10 patched to len(shim+FD+packed_padded), magic 'ARM\\x64' @ +0x38)
  FD   @ dec + 0x150, size 0x300000
  UNXNFAT1 packed payload @ dec + 0x300150, padded with zeros to a 4096-byte boundary
Also writes xigua-v3-menufw.img (shim + FD only, empty ramdisk) as a minimal comparison image.
"""
import argparse
import gzip
import hashlib
import importlib.util
import json
import os
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

FD_BASE = 0xA7100000
FD_SIZE = 0x300000
FD_SHA256 = 'ab164641587d5fd8d8e15ad460312584e01900dc0aeb0e6c76f348e2838bba9d'
MKBOOTIMG_FLAGS = ('base', 'kernel_offset', 'tags_offset', 'pagesize', 'header_version')
IMAGE = {
    'header_version': 4,
    'base': 0,
    'kernel_offset': 0x8000,
    'tags_offset': 0x1e00000,
    'pagesize': 4096,
}


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def load_ramdisk_codec(device):
    path = device / 'scripts' / 'xigua_ramdisk.py'
    spec = importlib.util.spec_from_file_location('xigua_ramdisk', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def wrap_bootimg(uefi, kernel_bytes, out_path, scratch):
    mkbootimg = uefi / 'Resources/Scripts/mkbootimg.py'
    kpath = scratch / (out_path.stem + '.Image.gz-dtb')
    empty_ramdisk = scratch / (out_path.stem + '.empty-ramdisk')
    kpath.write_bytes(kernel_bytes)
    empty_ramdisk.write_bytes(b'')
    cmd = [sys.executable, str(mkbootimg), '--kernel', str(kpath), '--ramdisk', str(empty_ramdisk), '-o', str(out_path)]
    for key in MKBOOTIMG_FLAGS:
        cmd += [f'--{key}', str(IMAGE[key])]
    subprocess.run(cmd, check=True)
    return verify(out_path)


def verify(out_path):
    data = out_path.read_bytes()
    if data[:8] != b'ANDROID!':
        raise SystemExit(f'{out_path.name}: missing ANDROID! magic')
    kernel_size, ramdisk_size, os_version, header_size = struct.unpack_from('<4I', data, 8)
    version = struct.unpack_from('<I', data, 40)[0]
    assert version == 4, (out_path.name, 'header_version', version)
    assert header_size == 1584, (out_path.name, 'header_size', header_size)
    assert kernel_size > 0 and ramdisk_size == 0, (out_path.name, kernel_size, ramdisk_size)
    start = 4096 * max(1, -(-header_size // 4096))
    kernel = data[start:start + kernel_size]
    unpacker = zlib.decompressobj(16 + zlib.MAX_WBITS)
    dec = unpacker.decompress(kernel)
    assert unpacker.eof, f'{out_path.name}: gzip stream incomplete'
    dtb_tail = unpacker.unused_data
    assert dtb_tail[:4] == b'\xd0\x0d\xfe\xed' and struct.unpack_from('>I', dtb_tail, 4)[0] == len(dtb_tail), \
        f'{out_path.name}: appended FDT invalid'
    assert dec[56:60] == b'ARM\x64', f'{out_path.name}: BootShim ARM64 magic missing'
    assert struct.unpack_from('<Q', dec, 0x08)[0] == FD_BASE, f'{out_path.name}: shim text_offset mismatch'
    assert struct.unpack_from('<Q', dec, 0x130)[0] == 0xA70FF000, f'{out_path.name}: shim mailbox address missing'
    assert dec[0x138:0x140] == b'UNXNFAT1', f'{out_path.name}: shim UNXNFAT1 literal missing'
    assert dec[0x140:0x148] == b'UNXNRDK1', f'{out_path.name}: shim UNXNRDK1 mailbox signature missing'
    image_size = struct.unpack_from('<Q', dec, 0x10)[0]
    assert image_size == len(dec), f'{out_path.name}: image_size {image_size:#x} != decompressed length {len(dec):#x}'
    fd_sha = sha256(dec[0x150:0x300150])
    assert fd_sha == FD_SHA256, f'{out_path.name}: embedded FD sha256 {fd_sha} != {FD_SHA256}'
    has_unxn = dec[0x300150:0x300158] == b'UNXNFAT1'
    unxn_logical, unxn_count = None, None
    if has_unxn:
        base = 0x300150
        unxn_size = len(dec) - base
        logical, chunk, count = struct.unpack_from('<QII', dec, base + 8)
        assert chunk == 0x100000, (out_path.name, 'unxn chunk size', chunk)
        assert 0 < count <= 1024 and count == (logical + chunk - 1) // chunk, (out_path.name, 'unxn chunk count', count, logical)
        table_end = 24 + count * 8
        assert table_end <= unxn_size, (out_path.name, 'unxn table exceeds stream', table_end, unxn_size)
        last_off, last_len = struct.unpack_from('<II', dec, base + table_end - 8)
        last_end = last_off + last_len
        assert last_off >= table_end and last_len >= 8, (out_path.name, 'unxn last entry invalid', last_off, last_len)
        assert last_end <= unxn_size and ((last_end + 4095) // 4096) * 4096 <= unxn_size, \
            (out_path.name, 'unxn last entry exceeds stream', last_off, last_len, unxn_size)
        unxn_logical, unxn_count = logical, count
    return {
        'image': out_path.name,
        'image_bytes': len(data),
        'image_sha256': sha256(data),
        'kernel_size': kernel_size,
        'ramdisk_bytes': ramdisk_size,
        'header_version': version,
        'header_size': header_size,
        'decompressed_image_size': image_size,
        'fd_sha256': fd_sha,
        'dtb_bytes': len(dtb_tail),
        'embedded_unxnfat1_offset': '0x300150' if has_unxn else None,
        'unxnfat1_logical_bytes': unxn_logical,
        'unxnfat1_chunks': unxn_count,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--unixnu', required=True)
    ap.add_argument('--uefi', required=True)
    ap.add_argument('--device', required=True)
    ap.add_argument('--payload', required=True)
    ap.add_argument('--out', required=True)
    args = ap.parse_args()

    unixnu, uefi, device = Path(args.unixnu).resolve(), Path(args.uefi).resolve(), Path(args.device).resolve()
    _ = unixnu  # accepted for CLI compatibility; shim is prebuilt (mailbox-capable) so no shim compilation is needed
    payload_img = Path(args.payload).resolve()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)

    fd = (device / 'prebuilt' / 'SILICIUM_UEFI.fd').read_bytes()
    assert len(fd) == FD_SIZE and sha256(fd) == FD_SHA256, 'prebuilt/SILICIUM_UEFI.fd mismatch'
    shim = (device / 'prebuilt' / 'bootshim-mbox.bin').read_bytes()
    assert len(shim) == 0x150, f'unexpected bootshim-mbox.bin size {len(shim):#x} (expected 0x150)'
    assert shim[0x38:0x3c] == b'ARM\x64', 'bootshim-mbox.bin missing ARM64 magic'
    assert struct.unpack_from('<Q', shim, 0x08)[0] == FD_BASE, 'bootshim-mbox.bin text_offset mismatch'
    assert struct.unpack_from('<Q', shim, 0x130)[0] == 0xA70FF000, 'bootshim-mbox.bin mailbox address mismatch'
    assert shim[0x138:0x140] == b'UNXNFAT1' and shim[0x140:0x148] == b'UNXNRDK1', 'bootshim-mbox.bin mailbox constants missing'
    dtb = (device / 'prebuilt' / 'pja110.dtb').read_bytes()
    assert dtb[:4] == b'\xd0\x0d\xfe\xed' and struct.unpack_from('>I', dtb, 4)[0] == len(dtb), 'prebuilt/pja110.dtb invalid'
    if not payload_img.is_file():
        raise SystemExit(f'payload.img not found: {payload_img}')

    # Make sure TianoCompress installed in /usr/local/bin or Homebrew prefix is found by ramdisk.compressor().
    os.environ['PATH'] = '/usr/local/bin' + os.pathsep + os.environ.get('PATH', '')

    with tempfile.TemporaryDirectory(prefix='xigua-pack-') as td:
        scratch = Path(td)
        codec = load_ramdisk_codec(device)
        packed_path = scratch / 'ramdisk.packed'
        codec.encode(payload_img, packed_path)
        packed = packed_path.read_bytes()
        assert packed[:8] == b'UNXNFAT1', 'packed payload is not UNXNFAT1'
        pad = (-len(packed)) & 0xfff
        blob = bytearray(shim + fd + packed + b'\x00' * pad)
        assert len(blob) == 0x300150 + len(packed) + pad and (len(blob) - 0x300150) % 4096 == 0 \
            and blob[0x300150:0x300158] == b'UNXNFAT1'
        struct.pack_into('<Q', blob, 0x10, len(blob))
        kernel = gzip.compress(bytes(blob), mtime=0) + dtb
        boot_path = out / 'xigua-v3-boot.img'
        rep_boot = wrap_bootimg(uefi, kernel, boot_path, scratch)
        rep_boot.update(
            shim_bytes=len(shim),
            payload_fat_bytes=payload_img.stat().st_size,
            payload_fat_sha256=sha256(payload_img.read_bytes()),
            packed_payload_bytes=len(packed),
            packed_payload_sha256=sha256(packed),
            layout='gzip(shim 0x150 + FD 0x300000 + UNXNFAT1 padded 4K) + pja110.dtb; image_size @ +0x10 = len(shim+FD+packed_padded); Android v4 ramdisk slot empty',
        )
        assert rep_boot['embedded_unxnfat1_offset'] == '0x300150'
        (out / 'xigua-v3-boot.json').write_text(json.dumps(rep_boot, indent=2) + '\n')
        print('verified full image:', json.dumps(rep_boot))

        menu_blob = bytearray(shim + fd)
        struct.pack_into('<Q', menu_blob, 0x10, len(menu_blob))
        menu_kernel = gzip.compress(bytes(menu_blob), mtime=0) + dtb
        menu_path = out / 'xigua-v3-menufw.img'
        rep_menu = wrap_bootimg(uefi, menu_kernel, menu_path, scratch)
        rep_menu.update(shim_bytes=len(shim), layout='gzip(shim 0x150 + FD 0x300000) + pja110.dtb; empty ramdisk (UEFI menu only, no payload)')
        (out / 'xigua-v3-menufw.json').write_text(json.dumps(rep_menu, indent=2) + '\n')
        print('verified menufw image:', json.dumps(rep_menu))

    lines = []
    for name in ('xigua-v3-boot.img', 'xigua-v3-menufw.img'):
        lines.append(f'{sha256((out / name).read_bytes())}  {name}')
    (out / 'SHA256SUMS.txt').write_text('\n'.join(lines) + '\n')
    print('\n'.join(lines))


if __name__ == '__main__':
    main()
