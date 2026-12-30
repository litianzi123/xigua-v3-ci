#!/usr/bin/env python3
"""Pure-Python codesign replacement for Linux CI (ad-hoc SHA-256 CodeDirectory v0x20001).

Supports the subset of codesign(1) used by UniXNU, XnuPrelink payloads, AppSync and
build-xigua-v4-runtime.py:
  --force --sign - --pagesize N --digest-algorithm sha256 --identifier ID
  --preserve-metadata=identifier,entitlements,flags --entitlements FILE
  --detached SIG --verify --strict --display -d --verbose=4 --entitlements :-
"""
import hashlib
import math
import os
from pathlib import Path
import struct
import sys

CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_ENTITLEMENTS = 0xFADE7171
CSSLOT_CODEDIRECTORY = 0
CSSLOT_ENTITLEMENTS = 5
CDHASH_VERSION = 0x20001
CS_ADHOC = 0x2
LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D
MH_MAGIC_64 = 0xFEEDFACF
DEFAULT_ENTITLEMENTS_PLIST = (
    b'<?xml version="1.0" encoding="UTF-8"?>\n'
    b'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
    b'"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
    b'<plist version="1.0"><dict/></plist>\n'
)


def fail(msg):
    sys.stderr.write(f'codesign: {msg}\n')
    sys.exit(1)


def align_up(value, alignment):
    return (value + alignment - 1) & ~(alignment - 1)


def parse_superblob(blob):
    if len(blob) < 12:
        raise ValueError('superblob too small')
    magic, length, count = struct.unpack_from('>III', blob, 0)
    if magic != CSMAGIC_EMBEDDED_SIGNATURE:
        raise ValueError(f'bad superblob magic {magic:#x}')
    if length > len(blob) or length < 12 + 8 * count:
        raise ValueError('bad superblob length')
    slots = {}
    for i in range(count):
        slot_type, offset = struct.unpack_from('>II', blob, 12 + 8 * i)
        if offset + 8 > length:
            raise ValueError('bad blob offset')
        bmagic, blength = struct.unpack_from('>II', blob, offset)
        if blength < 8 or offset + blength > length:
            raise ValueError('bad inner blob length')
        slots[slot_type] = blob[offset:offset + blength]
    return slots


def cd_field(cd, name):
    fields = {
        'flags': 12, 'hashOffset': 16, 'identOffset': 20, 'nSpecialSlots': 24,
        'nCodeSlots': 28, 'codeLimit': 32,
    }
    return struct.unpack_from('>I', cd, fields[name])[0]


def cd_identifier(cd):
    pos = cd_field(cd, 'identOffset')
    end = cd.find(b'\x00', pos)
    if end < 0:
        end = len(cd)
    return cd[pos:end].decode('utf-8', 'replace')


def cd_entitlements_xml(slots):
    ent = slots.get(CSSLOT_ENTITLEMENTS)
    if not ent or len(ent) < 8:
        return None
    magic, blength = struct.unpack_from('>II', ent, 0)
    if magic != CSMAGIC_ENTITLEMENTS or blength < 8 or blength > len(ent):
        return None
    return ent[8:blength]


def build_codedirectory(slice_prefix, identifier, ent_xml, flags, page_size, platform_byte=0):
    ident_bytes = identifier.encode('utf-8') + b'\x00'
    hash_size = 32
    hash_type = 2
    n_special = 5 if ent_xml else 0
    n_code = (len(slice_prefix) + page_size - 1) // page_size
    ident_offset = 40
    hash_offset = align_up(ident_offset + len(ident_bytes), 4)
    if n_special:
        # special slot hashes (entitlements at -5) live before the code slot hashes
        hash_offset += n_special * hash_size
    total_len = hash_offset + n_code * hash_size
    cd = bytearray(total_len)
    page_bits = int(round(math.log2(page_size)))
    struct.pack_into(
        '>IIIIIIII', cd, 0,
        CSMAGIC_CODEDIRECTORY, total_len, CDHASH_VERSION, flags,
        hash_offset, ident_offset, n_special, n_code,
    )
    struct.pack_into('>I', cd, 32, len(slice_prefix))
    cd[36] = hash_size
    cd[37] = hash_type
    cd[38] = platform_byte & 0xFF
    cd[39] = page_bits
    cd[ident_offset:ident_offset + len(ident_bytes)] = ident_bytes
    if ent_xml:
        # Apple/ldid hash the whole entitlements blob (magic + length + payload) into slot -5.
        ent_blob = struct.pack('>II', CSMAGIC_ENTITLEMENTS, 8 + len(ent_xml)) + ent_xml
        digest = hashlib.sha256(ent_blob).digest()
        ent_hash_pos = hash_offset - 5 * hash_size
        cd[ent_hash_pos:ent_hash_pos + hash_size] = digest
    for i in range(n_code):
        start = i * page_size
        end = min(start + page_size, len(slice_prefix))
        digest = hashlib.sha256(slice_prefix[start:end]).digest()
        pos = hash_offset + i * hash_size
        cd[pos:pos + hash_size] = digest
    return bytes(cd)


def build_superblob(cd_bytes, ent_xml):
    blobs = [(CSSLOT_CODEDIRECTORY, cd_bytes)]
    if ent_xml:
        ent_blob = struct.pack('>II', CSMAGIC_ENTITLEMENTS, 8 + len(ent_xml)) + ent_xml
        if len(ent_blob) % 4:
            ent_blob += b'\x00' * (4 - len(ent_blob) % 4)
        blobs.append((CSSLOT_ENTITLEMENTS, ent_blob))
    header_size = 12 + 8 * len(blobs)
    offset = header_size
    index = []
    body = bytearray()
    for slot_type, payload in blobs:
        index.append((slot_type, offset))
        body.extend(payload)
        offset += len(payload)
    total_len = offset
    out = bytearray(struct.pack('>III', CSMAGIC_EMBEDDED_SIGNATURE, total_len, len(blobs)))
    for slot_type, blob_offset in index:
        out.extend(struct.pack('>II', slot_type, blob_offset))
    out.extend(body)
    return bytes(out)


def parse_macho_header(buf, base=0):
    if base + 32 > len(buf):
        raise ValueError('slice too small')
    magic = struct.unpack_from('<I', buf, base)[0]
    if magic != MH_MAGIC_64:
        raise ValueError(f'not MH_MAGIC_64: {magic:#x}')
    ncmds = struct.unpack_from('<I', buf, base + 16)[0]
    off = base + 32
    segments = []
    cs_cmd = None
    max_end = 0
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<II', buf, off)
        if cmdsize < 8:
            raise ValueError('bad load command size')
        if cmd == LC_SEGMENT_64:
            fileoff, filesize = struct.unpack_from('<QQ', buf, off + 40)
            vmsize = struct.unpack_from('<Q', buf, off + 32)[0]
            segments.append({'off': off, 'fileoff': fileoff, 'filesize': filesize, 'vmsize': vmsize})
            if filesize:
                max_end = max(max_end, fileoff + filesize)
        elif cmd == LC_CODE_SIGNATURE:
            dataoff, datasize = struct.unpack_from('<II', buf, off + 8)
            cs_cmd = (off, dataoff, datasize)
        off += cmdsize
    return {'ncmds': ncmds, 'segments': segments, 'cs_cmd': cs_cmd, 'max_end': max_end}


def sign_slice(sbytes, opts):
    info = parse_macho_header(sbytes, 0)
    old_cd = None
    old_ent = None
    old_platform = 0
    if info['cs_cmd']:
        _, old_off, old_size = info['cs_cmd']
        try:
            raw = sbytes[old_off:old_off + old_size]
            slots = parse_superblob(raw)
            old_cd = slots.get(CSSLOT_CODEDIRECTORY)
            old_ent = cd_entitlements_xml(slots)
            if old_cd and len(old_cd) > 38:
                old_platform = old_cd[38]
        except Exception:
            old_cd = None

    preserve = opts['preserve']
    identifier = opts['identifier']
    if identifier is None:
        if old_cd is not None and (preserve is None or 'identifier' in preserve):
            identifier = cd_identifier(old_cd)
        else:
            identifier = Path(opts['target']).stem
    ent_xml = opts['entitlements']
    if ent_xml is None and old_ent is not None and (preserve is None or 'entitlements' in preserve):
        ent_xml = old_ent
    flags = CS_ADHOC
    if preserve is not None and 'flags' in preserve and old_cd is not None:
        flags = cd_field(old_cd, 'flags') | CS_ADHOC

    page_size = opts['pagesize']
    if page_size is None:
        if old_cd is not None and len(old_cd) > 39 and old_cd[39] < 24:
            page_size = 1 << old_cd[39]
        else:
            page_size = 4096
    if page_size & (page_size - 1):
        fail(f'pagesize must be power of two: {page_size}')

    # First estimate superblob size to choose placement without overlap.
    _, old_off, old_size = info['cs_cmd'] if info['cs_cmd'] else (0, 0, 0)
    next_after_sig = len(sbytes)
    for seg in info['segments']:
        end = seg['fileoff'] + seg['filesize']
        if end > old_off and (old_off == 0 or end <= old_off or old_off < seg['fileoff']):
            pass
    # Compute placement: prefer original dataoff if it stays at/after non-LINKEDIT segments
    # and either overwrites old sig in place or extends at EOF. Otherwise place at max segment end.
    non_linkedit_max = 0
    linkedit = None
    for seg in info['segments']:
        name_end = sbytes.find(b'\x00', seg['off'] + 8)
        segname = sbytes[seg['off'] + 8:name_end]
        if segname == b'__LINKEDIT':
            linkedit = seg
        else:
            non_linkedit_max = max(non_linkedit_max, seg['fileoff'] + seg['filesize'])
    if linkedit is None:
        linkedit = {'off': None, 'fileoff': non_linkedit_max, 'filesize': 0, 'vmsize': 0}

    if old_off and old_off >= non_linkedit_max:
        new_off = old_off
    else:
        new_off = align_up(max(non_linkedit_max, linkedit['fileoff'] + linkedit['filesize']), 16)

    def layout_for(off):
        n_code = (off + page_size - 1) // page_size
        ident_len = len(identifier.encode('utf-8')) + 1
        n_special = 5 if ent_xml else 0
        hash_off = align_up(40 + ident_len, 4) + n_special * 32
        cd_len = hash_off + n_code * 32
        ent_len = align_up(8 + len(ent_xml), 4) if ent_xml else 0
        count = 2 if ent_xml else 1
        super_len = 12 + 8 * count + align_up(cd_len, 4) + ent_len
        return n_code, hash_off, cd_len, super_len

    new_off = align_up(new_off, 16)
    n_code, hash_offset, cd_len, super_len = layout_for(new_off)
    # Ensure signature fits in place before any following segment or EOF.
    ceiling = len(sbytes)
    for seg in info['segments']:
        if seg['fileoff'] >= new_off and seg['off'] != (linkedit['off'] if linkedit else -1):
            ceiling = min(ceiling, seg['fileoff'])
    if new_off + super_len > ceiling:
        new_off = align_up(max(non_linkedit_max, linkedit['fileoff'] + linkedit['filesize']), 16)
        n_code, hash_offset, cd_len, super_len = layout_for(new_off)

    if not info['cs_cmd']:
        fail('Mach-O has no LC_CODE_SIGNATURE load command to patch')

    end_pos = new_off + super_len
    buf = bytearray(sbytes)
    if end_pos > len(buf):
        buf.extend(b'\x00' * (end_pos - len(buf)))
    # Patch LC_CODE_SIGNATURE and __LINKEDIT sizes BEFORE hashing: both live in page 0,
    # and patching them after build_codedirectory invalidates the page-0 code slot hash.
    cso = info['cs_cmd'][0]
    struct.pack_into('<II', buf, cso + 8, new_off, super_len)
    if linkedit['off'] is not None:
        so = linkedit['off']
        new_fs = max(linkedit['filesize'], end_pos - linkedit['fileoff'])
        new_vm = max(linkedit['vmsize'], align_up(new_fs, 0x4000))
        struct.pack_into('<Q', buf, so + 32, new_vm)
        struct.pack_into('<Q', buf, so + 48, new_fs)
    prefix = bytes(buf[:new_off])
    cd_bytes = build_codedirectory(prefix, identifier, ent_xml, flags, page_size, old_platform)
    superblob = build_superblob(cd_bytes, ent_xml)
    if len(superblob) != super_len or len(cd_bytes) != cd_len:
        fail(f'internal layout mismatch: superblob {len(superblob)} vs {super_len}, cd {len(cd_bytes)} vs {cd_len}')
    buf[new_off:end_pos] = superblob
    return bytes(buf), cd_bytes


def get_embedded_slots(slice_bytes):
    info = parse_macho_header(slice_bytes, 0)
    if not info['cs_cmd']:
        raise ValueError('no LC_CODE_SIGNATURE')
    _, dataoff, datasize = info['cs_cmd']
    raw = slice_bytes[dataoff:dataoff + datasize]
    return parse_superblob(raw)


def iter_slices(data):
    if len(data) < 8:
        fail('file too small for Mach-O')
    magic = struct.unpack_from('>I', data, 0)[0]
    if magic in (0xCAFEBABE, 0xCAFEBABF):
        nfat = struct.unpack_from('>I', data, 4)[0]
        entry_size = 20 if magic == 0xCAFEBABE else 32
        archs = []
        for i in range(nfat):
            pos = 8 + i * entry_size
            if magic == 0xCAFEBABE:
                cpu, sub, off, size, align = struct.unpack_from('>iiIII', data, pos)
                archs.append([cpu, sub, off, size, align, 0])
            else:
                cpu, sub, off, size, align, res = struct.unpack_from('>iiQQII', data, pos)
                archs.append([cpu, sub, off, size, align, res])
        return ('fat', magic, archs)
    elif struct.unpack_from('<I', data, 0)[0] == MH_MAGIC_64:
        return ('thin', None, None)
    raise ValueError(f'unsupported magic {data[:4].hex()}')


def parse_args(argv):
    opts = {
        'verify': False, 'display': False, 'strict': False, 'force': False,
        'sign': None, 'pagesize': None, 'identifier': None, 'entitlements_arg': None,
        'preserve': None, 'detached': None, 'verbose': 0, 'entitlements_out': None,
        'digest': None, 'files': [],
    }
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == '--force' or a == '-f':
            opts['force'] = True
        elif a == '--verify' or a == '-v':
            if a == '-v' and i + 1 < len(argv) and argv[i + 1].isdigit():
                opts['verbose'] = int(argv[i + 1]); i += 1
            else:
                opts['verify'] = True
        elif a == '--strict':
            opts['strict'] = True
        elif a in ('--display', '-d'):
            opts['display'] = True
        elif a == '--sign' or a == '-s':
            i += 1; opts['sign'] = argv[i]
        elif a.startswith('--sign='):
            opts['sign'] = a.split('=', 1)[1]
        elif a == '--pagesize':
            i += 1; opts['pagesize'] = int(argv[i])
        elif a.startswith('--pagesize='):
            opts['pagesize'] = int(a.split('=', 1)[1])
        elif a == '--identifier' or a == '-i':
            i += 1; opts['identifier'] = argv[i]
        elif a.startswith('--identifier='):
            opts['identifier'] = a.split('=', 1)[1]
        elif a == '--entitlements':
            i += 1; opts['entitlements_arg'] = argv[i]
        elif a.startswith('--entitlements='):
            opts['entitlements_arg'] = a.split('=', 1)[1]
        elif a == '--preserve-metadata':
            if i + 1 < len(argv) and not argv[i + 1].startswith('-'):
                i += 1; val = argv[i]
            else:
                val = 'identifier,entitlements,flags'
            opts['preserve'] = set(x.strip() for x in val.split(',') if x.strip())
        elif a.startswith('--preserve-metadata='):
            val = a.split('=', 1)[1]
            opts['preserve'] = set(x.strip() for x in val.split(',') if x.strip())
        elif a == '--detached':
            i += 1; opts['detached'] = argv[i]
        elif a.startswith('--detached='):
            opts['detached'] = a.split('=', 1)[1]
        elif a.startswith('--verbose='):
            opts['verbose'] = int(a.split('=', 1)[1])
        elif a.startswith('--digest-algorithm'):
            if '=' not in a:
                i += 1; opts['digest'] = argv[i]
        elif a == '--options' or a.startswith('--options='):
            if '=' not in a:
                i += 1
        elif a.startswith('--'):
            # tolerate unknown flags such as --timestamp=none or bare --deep
            if '=' not in a and i + 1 < len(argv) and a in ('--team-id',):
                i += 1
        elif a.startswith('-') and len(a) > 1:
            # -v4 style handled above or ignored
            pass
        else:
            opts['files'].append(a)
        i += 1
    if opts['entitlements_arg'] == ':-':
        opts['entitlements_out'] = ':-'
        opts['entitlements_arg'] = None
    if opts['entitlements_arg']:
        ent_path = Path(opts['entitlements_arg'])
        raw = ent_path.read_bytes()
        if b'<plist' in raw or b'<dict' in raw:
            start = raw.find(b'<?xml')
            if start < 0:
                start = raw.find(b'<plist')
            opts['entitlements'] = raw[start:] if start >= 0 else raw
        else:
            opts['entitlements'] = raw
    else:
        opts['entitlements'] = None
    return opts


def main():
    opts = parse_args(sys.argv[1:])
    if not opts['files']:
        fail('no file operand')
    target = Path(opts['files'][-1])
    opts['target'] = str(target)
    data = target.read_bytes()

    # Verify mode
    if opts['verify']:
        try:
            kind, _, archs = iter_slices(data)
        except Exception:
            kind = 'nonmacho'
        try:
            if opts['detached']:
                slots = parse_superblob(Path(opts['detached']).read_bytes())
                _verify_against_bytes(data, slots)
            elif kind == 'thin':
                _verify_against_bytes(data, get_embedded_slots(data))
            elif kind == 'fat':
                for s in _slice_bytes_list(data):
                    _verify_against_bytes(s, get_embedded_slots(s))
            else:
                fail('not a signed Mach-O and no --detached given')
        except SystemExit:
            raise
        except Exception as exc:
            fail(f'verification failed for {target}: {exc}')
        return 0

    # Display / entitlements dump mode
    if opts['display'] or opts['entitlements_out'] is not None:
        cd = None
        ent_xml = None
        if opts['detached']:
            slots = parse_superblob(Path(opts['detached']).read_bytes())
            cd = slots.get(CSSLOT_CODEDIRECTORY)
            ent_xml = cd_entitlements_xml(slots)
        else:
            try:
                kind, _, _ = iter_slices(data)
                if kind == 'thin':
                    slots = get_embedded_slots(data)
                    cd = slots.get(CSSLOT_CODEDIRECTORY)
                    ent_xml = cd_entitlements_xml(slots)
                elif kind == 'fat':
                    for s in _slice_bytes_list(data):
                        slots = get_embedded_slots(s)
                        cd = slots.get(CSSLOT_CODEDIRECTORY)
                        ent_xml = cd_entitlements_xml(slots)
                        break
            except Exception as exc:
                if opts['entitlements_out'] == ':-':
                    sys.stdout.buffer.write(DEFAULT_ENTITLEMENTS_PLIST)
                    return 0
                fail(str(exc))
        if opts['entitlements_out'] == ':-':
            sys.stdout.buffer.write(ent_xml if ent_xml else DEFAULT_ENTITLEMENTS_PLIST)
            sys.stdout.buffer.flush()
            return 0
        if cd is not None:
            cdhash = hashlib.sha256(cd).hexdigest()[:40]
            sys.stderr.write(f'Identifier={cd_identifier(cd)}\n')
            sys.stderr.write(f'CDHash={cdhash}\n')
            sys.stderr.flush()
        return 0

    # Signing mode
    ent_xml = opts['entitlements']
    if opts['detached']:
        # Always produce pure SuperBlob to detached path without modifying target.
        page_size = opts['pagesize'] or 4096
        identifier = opts['identifier'] or target.stem
        cd_bytes = build_codedirectory(data[:len(data)], identifier, ent_xml, CS_ADHOC, page_size, 0)
        superblob = build_superblob(cd_bytes, ent_xml)
        Path(opts['detached']).write_bytes(superblob)
        return 0

    if data[:4] not in (b'\xcf\xfa\xed\xfe', b'\xca\xfe\xba\xbe', b'\xca\xfe\xba\xbf'):
        # Host-built ELF tools (e.g. XNU SETUP/config on Linux) cannot and need not be Mach-O signed.
        sys.stderr.write(f'codesign-linux: skipping non-Mach-O host binary {target}\n')
        return 0

    kind, magic, archs = iter_slices(data)
    if kind == 'thin':
        signed, _ = sign_slice(data, opts)
        tmp = target.with_name(target.name + '.cs.tmp')
        tmp.write_bytes(signed)
        os.replace(tmp, target)
    else:
        slices = []
        for arch in archs:
            s = data[arch[2]:arch[2] + arch[3]]
            signed, _ = sign_slice(s, opts)
            slices.append((arch, signed))
        entry_size = 20 if magic == 0xCAFEBABE else 32
        header_size = 8 + entry_size * len(slices)
        pos = align_up(header_size, 1 << max(a[4] for a in slices[0:1]) if slices else 12)
        out = bytearray(b'\x00' * pos)
        out[0:4] = struct.pack('>I', magic)
        struct.pack_into('>I', out, 4, len(slices))
        cursor = pos
        for idx, (arch, sbytes) in enumerate(slices):
            align = arch[4]
            aligned = align_up(cursor, 1 << align)
            out.extend(b'\x00' * (aligned - cursor))
            cursor = aligned
            arch[2] = cursor
            arch[3] = len(sbytes)
            epos = 8 + idx * entry_size
            if magic == 0xCAFEBABE:
                struct.pack_into('>iiIII', out, epos, arch[0], arch[1], arch[2], arch[3], arch[4])
            else:
                struct.pack_into('>iiQQII', out, epos, arch[0], arch[1], arch[2], arch[3], arch[4], arch[5])
            out.extend(sbytes)
            cursor += len(sbytes)
        tmp = target.with_name(target.name + '.cs.tmp')
        tmp.write_bytes(bytes(out))
        os.replace(tmp, target)
    return 0


def _slice_bytes_list(data):
    kind, magic, archs = iter_slices(data)
    if kind == 'thin':
        return [data]
    return [data[a[2]:a[2] + a[3]] for a in archs]


def _verify_against_bytes(buf, slots):
    cd = slots.get(CSSLOT_CODEDIRECTORY)
    if not cd or len(cd) < 40:
        raise ValueError('missing CodeDirectory')
    magic, length = struct.unpack_from('>II', cd, 0)
    if magic != CSMAGIC_CODEDIRECTORY or length > len(cd):
        raise ValueError('bad CodeDirectory magic/length')
    hash_offset = cd_field(cd, 'hashOffset')
    n_code = cd_field(cd, 'nCodeSlots')
    code_limit = cd_field(cd, 'codeLimit')
    n_special = cd_field(cd, 'nSpecialSlots')
    hash_size = cd[36]
    page_size = 1 << cd[39]
    if hash_size != 32 or cd[37] != 2:
        raise ValueError('expected SHA-256 CodeDirectory')
    if code_limit > len(buf):
        raise ValueError(f'codeLimit {code_limit} exceeds file size {len(buf)}')
    for i in range(n_code):
        start = i * page_size
        end = min(start + page_size, code_limit)
        digest = hashlib.sha256(buf[start:end]).digest()
        pos = hash_offset + i * hash_size
        if pos + hash_size > length:
            raise ValueError('hash slot beyond CodeDirectory length')
        if cd[pos:pos + hash_size] != digest:
            raise ValueError(f'page {i} hash mismatch')
    ent_raw = slots.get(CSSLOT_ENTITLEMENTS)
    if ent_raw and n_special >= 5:
        pos = hash_offset - 5 * hash_size
        want = cd[pos:pos + hash_size]
        cands = {hashlib.sha256(ent_raw).digest()}
        if len(ent_raw) >= 8:
            # tolerate older signer that hashed only the XML payload
            cands.add(hashlib.sha256(ent_raw[8:]).digest())
        if want not in cands:
            raise ValueError('entitlements hash mismatch')


if __name__ == '__main__':
    sys.exit(main() or 0)
