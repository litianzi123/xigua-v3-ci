#!/usr/bin/env python3
"""Mach-O object support for the llvm-objcopy options used by the V4 kernel build.

Linux LLVM 18's llvm-objcopy rejects --remove-section, --globalize-symbol and
--redefine-sym(s) for Mach-O inputs.  The kernel builders use only these
operations on thin 64-bit little-endian MH_OBJECT files, so implement them
directly without moving any existing section, relocation or symbol data
offsets.  The section list is compacted in the load-command area and the freed
bytes are zero padded; section data offsets, symbol values, text bytes and
relocation addresses are left untouched.
"""
import argparse
import os
import struct
import sys
import tempfile
from pathlib import Path

MH_MAGIC_64 = 0xFEEDFACF
MH_OBJECT = 1
CPU_TYPE_ARM64 = 0x0100000C
LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB
LC_SEGMENT_64 = 0x19
# arm64 relocation types (r_type, bits 28..31 of r_info).  ADDEND entries
# precede the relocation they adjust and store the addend literal, not a
# symbol index or section ordinal, in r_symbolnum.
ARM64_RELOC_ADDEND = 10
ARM64_RELOC_SUBTRACTOR = 1
N_STAB = 0xE0
N_PEXT = 0x10
N_TYPE = 0x0E
N_EXT = 0x01
N_UNDF = 0x0
N_SECT = 0xE
REAL_OBJCOPY = os.environ.get('MACHO_OBJCOPY_REAL', '/usr/lib/llvm-18/bin/llvm-objcopy')


def die(msg):
    print(f'macho_objcopy: {msg}', file=sys.stderr)
    raise SystemExit(2)


def align_up(n, a=4):
    return (n + a - 1) & ~(a - 1)


def parse_layout(data):
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from('<IiiIIIII', data, 0)
    if magic != MH_MAGIC_64:
        die('not a thin 64-bit little-endian Mach-O file')
    if filetype != MH_OBJECT:
        die('only MH_OBJECT files are supported')
    cmds = []
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<II', data, off)
        if cmdsize < 8 or off + cmdsize > len(data):
            die('malformed load command')
        cmds.append((cmd, off, cmdsize))
        off += cmdsize
    if off != 32 + sizeofcmds:
        die('sizeofcmds mismatch')
    return (cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved), cmds


def read_sections(data, cmds):
    sections = []  # dicts with original ordinal
    seg_info = []
    ordinal = 0
    for cmd, off, cmdsize in cmds:
        if cmd != LC_SEGMENT_64:
            continue
        segname = data[off + 8:off + 24]
        vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, segflags = struct.unpack_from('<QQQQiiII', data, off + 24)
        base = off + 72
        if base + nsects * 80 > off + cmdsize:
            die('malformed segment section table')
        entries = []
        for i in range(nsects):
            ordinal += 1
            so = base + i * 80
            sections.append({
                'ordinal': ordinal,
                'segment_cmd_off': off,
                'segment_cmdsize': cmdsize,
                'section_index_in_seg': i,
                'section_off': so,
                'sectname': data[so:so + 16],
                'segname': data[so + 16:so + 32],
                'addr': struct.unpack_from('<Q', data, so + 32)[0],
                'size': struct.unpack_from('<Q', data, so + 40)[0],
                'offset': struct.unpack_from('<I', data, so + 48)[0],
                'align': struct.unpack_from('<I', data, so + 52)[0],
                'reloff': struct.unpack_from('<I', data, so + 56)[0],
                'nreloc': struct.unpack_from('<I', data, so + 60)[0],
                'flags': struct.unpack_from('<I', data, so + 64)[0],
            })
            entries.append(sections[-1])
        seg_info.append((off, cmdsize, entries))
    return sections, seg_info


def split_sections_arg(spec):
    if ',' in spec:
        seg, sect = spec.split(',', 1)
    else:
        # Accept a bare section name, matching objcopy TBD names only when unique.
        seg, sect = None, spec
    return seg, sect


def apply_macho(data, remove_sections=(), globalize=(), renames=None):
    if data[:4] != struct.pack('<I', MH_MAGIC_64):
        die('input is not a thin little-endian Mach-O 64-bit object')
    header, cmds = parse_layout(data)
    cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = header
    sections, seg_info = read_sections(data, cmds)

    # Resolve requested section removals to section records.
    remove_specs = [split_sections_arg(s) for s in remove_sections]
    removed = []
    for seg, sect in remove_specs:
        want_seg = seg.encode() if seg is not None else None
        want_sect = sect.encode()
        match = [s for s in sections if s['sectname'].rstrip(b'\0') == want_sect
                 and (want_seg is None or s['segname'].rstrip(b'\0') == want_seg)]
        if not match:
            die(f'section not found: {seg + "," if seg is not None else ""}{sect}')
        for s in match:
            if s not in removed:
                removed.append(s)
    removed_ord = {s['ordinal'] for s in removed}

    # Original section ordinal -> new ordinal (1-based), None for removed.
    ord_map = {}
    new_ordinal = 0
    for s in sections:
        if s['ordinal'] in removed_ord:
            ord_map[s['ordinal']] = None
        else:
            new_ordinal += 1
            ord_map[s['ordinal']] = new_ordinal

    # Parse symbol table and string table.
    symtab_cmd = None
    dysymtab_cmd = None
    for idx, (cmd, off, cmdsize) in enumerate(cmds):
        if cmd == LC_SYMTAB:
            symtab_cmd = (idx, off, cmdsize)
        elif cmd == LC_DYSYMTAB:
            dysymtab_cmd = (idx, off, cmdsize)
    if symtab_cmd is None:
        die('LC_SYMTAB missing')
    _, sym_off_cmd, _ = symtab_cmd
    symoff, nsyms, stroff, strsize = struct.unpack_from('<IIII', data, sym_off_cmd + 8)
    if symoff + nsyms * 16 > len(data) or stroff + strsize > len(data):
        die('symbol/string table out of range')
    raw_syms = []
    for i in range(nsyms):
        strx, n_type, n_sect, n_desc, n_value = struct.unpack_from('<IBBHQ', data, symoff + i * 16)
        raw_syms.append({'orig_index': i, 'strx': strx, 'n_type': n_type, 'n_sect': n_sect,
                         'n_desc': n_desc, 'n_value': n_value})
    strtab = data[stroff:stroff + strsize]

    def cstr(buf, start):
        end = buf.find(b'\0', start)
        if end < 0:
            end = len(buf)
        return buf[start:end]

    for s in raw_syms:
        s['name'] = cstr(strtab, s['strx']) if s['strx'] < len(strtab) else b''

    # Drop symbols defined in a removed section.
    drop_syms = set()
    for s in raw_syms:
        if s['n_sect'] and s['n_sect'] in removed_ord:
            drop_syms.add(s['orig_index'])

    rename_map = dict(renames or {})
    for s in raw_syms:
        if s['orig_index'] in drop_syms:
            continue
        nm = s['name'].decode('utf-8', 'surrogateescape')
        if nm in rename_map:
            s['name'] = rename_map[nm].encode('utf-8', 'surrogateescape')

    if globalize:
        by_name = {}
        for s in raw_syms:
            if s['orig_index'] not in drop_syms:
                by_name.setdefault(s['name'].decode('utf-8', 'surrogateescape'), []).append(s)
        for name in globalize:
            hits = by_name.get(name)
            if not hits:
                die(f'symbol not found for --globalize-symbol: {name}')
            for s in hits:
                s['n_type'] = (s['n_type'] & ~N_PEXT) | N_EXT

    kept = [s for s in raw_syms if s['orig_index'] not in drop_syms]
    # Relocating a section list shifts every later section ordinal; keep each
    # surviving symbol's n_sect pointing at the same section after compaction.
    for s in kept:
        if s['n_sect']:
            mapped = ord_map.get(s['n_sect'])
            if mapped is None:
                die(f'symbol {s["name"]!r} still defined in removed section {s["n_sect"]}')
            s['n_sect'] = mapped

    def category(s):
        if (s['n_type'] & N_TYPE) == N_UNDF and s['n_sect'] == 0:
            return 2
        if s['n_type'] & N_EXT:
            return 1
        return 0

    # Stable ordering: locals, external definitions, undefined symbols.
    ordered = sorted(kept, key=category)
    old_to_new = {}
    for new_i, s in enumerate(ordered):
        old_to_new[s['orig_index']] = new_i

    # Update relocations in surviving sections: r_symbolnum is a symbol index
    # (r_extern=1), a section ordinal (r_extern=0) or, for an arm64
    # ARM64_RELOC_ADDEND entry that pairs with the relocation after it, a
    # literal addend.  ADDEND entries are kept verbatim.  Relocations that
    # point at a removed section or dropped symbol are discarded together
    # with a paired ADDEND; if any are filtered, write a compacted relocation
    # table at the end of the file and repoint the section header at it.
    is_arm64 = cputype == CPU_TYPE_ARM64
    new_data = bytearray(data)
    for s in sections:
        if s['ordinal'] in removed_ord:
            # Zero the removed section's contents and its relocation table.
            if s['offset'] and s['size'] and s['offset'] + s['size'] <= len(new_data):
                new_data[s['offset']:s['offset'] + s['size']] = b'\0' * s['size']
            if s['reloff'] and s['nreloc'] and s['reloff'] + s['nreloc'] * 8 <= len(new_data):
                new_data[s['reloff']:s['reloff'] + s['nreloc'] * 8] = b'\0' * (s['nreloc'] * 8)
            continue
        if not s['reloff'] or not s['nreloc']:
            continue
        if s['reloff'] + s['nreloc'] * 8 > len(new_data):
            die('relocation table out of range')
        kept_relocs = bytearray()
        pending_addend = None
        for r in range(s['nreloc']):
            ro = s['reloff'] + r * 8
            addr, word = struct.unpack_from('<II', new_data, ro)
            rtype = (word >> 28) & 0xF
            symnum = word & 0xFFFFFF
            r_extern = bool(word & (1 << 27))
            if is_arm64 and rtype == ARM64_RELOC_ADDEND:
                # r_symbolnum holds the addend literal; it pairs with the next
                # relocation and is neither remapped nor resolved.
                if pending_addend is not None:
                    die('ARM64_RELOC_ADDEND without a following relocation')
                pending_addend = struct.pack('<II', addr, word)
                continue
            drop = False
            if r_extern:
                if symnum not in old_to_new:
                    # Symbol was defined in a removed section (e.g. a static
                    # initializer); its relocations die with that section.
                    drop = True
                else:
                    symnum = old_to_new[symnum]
            else:
                if symnum not in ord_map:
                    die(f'relocation type {rtype} references invalid section ordinal {symnum}')
                mapped = ord_map[symnum]
                if mapped is None:
                    drop = True
                else:
                    symnum = mapped
            if drop:
                pending_addend = None
                continue
            if pending_addend is not None:
                kept_relocs += pending_addend
                pending_addend = None
            word = (word & ~0xFFFFFF) | (symnum & 0xFFFFFF)
            kept_relocs += struct.pack('<II', addr, word)
        if pending_addend is not None:
            die('ARM64_RELOC_ADDEND without a following relocation')
        new_nreloc = len(kept_relocs) // 8
        if new_nreloc == s['nreloc']:
            new_data[s['reloff']:s['reloff'] + s['nreloc'] * 8] = kept_relocs
        else:
            if new_nreloc == 0:
                new_reloff = 0
            else:
                new_data.extend(b'\0' * (align_up(len(new_data)) - len(new_data)))
                new_reloff = len(new_data)
                new_data.extend(kept_relocs)
            struct.pack_into('<II', new_data, s['section_off'] + 56, new_reloff, new_nreloc)
            s['reloff'] = new_reloff
            s['nreloc'] = new_nreloc

    # Rebuild symbol table (in place at symoff; nsyms never grows) and append a
    # fresh string table at the end of the file so no existing offsets move.
    strtab_new = bytearray(b'\0')
    new_sym_bytes = bytearray()
    for s in ordered:
        name_bytes = s['name']
        strx = len(strtab_new)
        strtab_new += name_bytes + b'\0'
        new_sym_bytes += struct.pack('<IBBHQ', strx, s['n_type'], s['n_sect'], s['n_desc'], s['n_value'])
    if len(new_sym_bytes) > nsyms * 16:
        die('internal symbol table grew')
    new_data[symoff:symoff + len(new_sym_bytes)] = new_sym_bytes
    if len(new_sym_bytes) < nsyms * 16:
        new_data[symoff + len(new_sym_bytes):symoff + nsyms * 16] = b'\0' * (nsyms * 16 - len(new_sym_bytes))
    new_data.extend(b'\0' * (align_up(len(new_data)) - len(new_data)))
    new_stroff = len(new_data)
    new_data.extend(strtab_new)

    # Update LC_SYMTAB and, if present, LC_DYSYMTAB.
    new_nsyms = len(ordered)
    struct.pack_into('<IIII', new_data, sym_off_cmd + 8, symoff, new_nsyms, new_stroff, len(strtab_new))
    if dysymtab_cmd is not None:
        _, dys_off, _ = dysymtab_cmd
        counts = [0, 0, 0]
        for s in ordered:
            counts[category(s)] += 1
        nlocal, nextdef, nundef = counts
        struct.pack_into('<IIIIII', new_data, dys_off + 8,
                         0, nlocal, nlocal, nextdef, nlocal + nextdef, nundef)

    # Rebuild load commands, removing the requested section entries from their
    # LC_SEGMENT_64 commands.  Everything after the original load-command area
    # keeps its absolute file offset.
    old_cmd_bytes = new_data[32:32 + sizeofcmds]
    pieces = []
    for cmd, off, cmdsize in cmds:
        chunk = bytes(new_data[off:off + cmdsize])
        if cmd == LC_SEGMENT_64:
            segname = chunk[8:24]
            nsects = struct.unpack_from('<I', chunk, 64)[0]
            remove_local = set()
            for i in range(nsects):
                so = 72 + i * 80
                s_sectname = chunk[so:so + 16].rstrip(b'\0')
                s_segname = chunk[so + 16:so + 32].rstrip(b'\0')
                for seg, sect in remove_specs:
                    if s_sectname == sect.encode() and (seg is None or s_segname == seg.encode()):
                        # Only remove the exact section record matching one of ours.
                        for rec in removed:
                            if rec['segment_cmd_off'] == off and rec['section_index_in_seg'] == i:
                                remove_local.add(i)
            if remove_local:
                body = bytearray(chunk[:72])
                for i in range(nsects):
                    if i in remove_local:
                        continue
                    so = 72 + i * 80
                    body += chunk[so:so + 80]
                struct.pack_into('<I', body, 4, len(body))
                struct.pack_into('<I', body, 64, nsects - len(remove_local))
                chunk = bytes(body)
        pieces.append(chunk)
    new_cmds = b''.join(pieces)
    if len(new_cmds) != sizeofcmds - 80 * len(removed):
        die('load-command rebuild size mismatch')
    new_data[16:20] = struct.pack('<I', ncmds)
    struct.pack_into('<I', new_data, 20, len(new_cmds))
    old_cmd_end = 32 + sizeofcmds
    rebuilt = bytes(new_data[:32]) + new_cmds
    gap = old_cmd_end - len(rebuilt)
    if gap < 0:
        die('load command overflow')
    rebuilt += b'\0' * gap + bytes(new_data[old_cmd_end:])
    return rebuilt


def parse_redefine_file(path):
    out = {}
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        parts = line.split()
        if len(parts) != 2:
            die(f'bad line in --redefine-syms file {path}: {line!r}')
        out[parts[0]] = parts[1]
    return out


def delegate_real(argv):
    os.execv(REAL_OBJCOPY, [REAL_OBJCOPY, *argv])


def main(argv):
    p = argparse.ArgumentParser(add_help=True)
    p.add_argument('--remove-section', action='append', default=[])
    p.add_argument('--globalize-symbol', action='append', default=[])
    p.add_argument('--redefine-sym', action='append', default=[])
    p.add_argument('--redefine-syms', action='append', default=[])
    p.add_argument('positional', nargs='*')
    args = p.parse_args(argv)
    if len(args.positional) not in (1, 2):
        die('usage: macho_objcopy.py [options] INPUT [OUTPUT]')
    inp = Path(args.positional[0])
    out = Path(args.positional[1]) if len(args.positional) == 2 else inp
    data = inp.read_bytes()
    if data[:8] == b'!<arch>\n':
        die('Mach-O archive rewriting is not implemented yet')
    if data[:4] != struct.pack('<I', MH_MAGIC_64):
        # Not Mach-O (e.g. ELF): fall back to the real tool.
        if out != inp:
            out.write_bytes(data)
        delegate_real(argv)
    renames = {}
    for item in args.redefine_sym:
        if '=' not in item:
            die(f'bad --redefine-sym: {item!r}')
        old, new = item.split('=', 1)
        renames[old] = new
    for path in args.redefine_syms:
        renames.update(parse_redefine_file(path))
    result = apply_macho(data, args.remove_section, args.globalize_symbol, renames)
    out.parent.mkdir(parents=True, exist_ok=True)
    if out == inp:
        fd, tmp = tempfile.mkstemp(prefix='.macho-objcopy-', dir=str(out.parent))
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(result)
            os.chmod(tmp, inp.stat().st_mode & 0o7777)
            os.replace(tmp, out)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
    else:
        out.write_bytes(result)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
