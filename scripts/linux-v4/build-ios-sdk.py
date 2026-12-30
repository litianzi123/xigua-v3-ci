#!/usr/bin/env python3
"""Convert a Theos iPhoneOS .sdk (with .tbd text stubs) into a Mach-O stub dylib SDK
that cctools-port ld64 (no libtapi) can link directly on Linux.

Also:
  * installs libclang_rt.ios.a / iossim.a (minimal builtins) into clang resource dirs
  * guarantees usr/lib/crt1.o and usr/lib/Scrt1.o exist
  * moves .tbd files out of the SDK so ld64 never tries to parse YAML
"""
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

import yaml

CLT = Path('/opt/unixnu-linux/CommandLineTools/usr')
REAL_CLANG = '/opt/unixnu-linux/llvm/bin/clang'
LD = str(CLT / 'bin/ld')


def find_ld64_lld():
    """cctools ld64 refuses to link a dylib without libSystem.dylib (chicken-and-egg while
    bootstrapping the stub SDK), so prefer LLVM's ld64.lld for the stub dylibs."""
    cands = []
    try:
        for p in sorted(Path('/usr/lib').glob('llvm-*/bin/ld64.lld')):
            cands.append(str(p))
    except Exception:
        pass
    for p in ('/usr/lib/llvm-18/bin/ld64.lld', '/usr/bin/ld64.lld'):
        if Path(p).is_file():
            cands.append(p)
    for n in ('ld64.lld-18', 'ld64.lld'):
        w = shutil.which(n)
        if w:
            cands.append(w)
    for c in cands:
        if Path(c).is_file():
            return c
    return None


LD64_LLD = find_ld64_lld()

_SYM_RE = re.compile(r'^[A-Za-z_.$][A-Za-z0-9_.$]*$')


def asm_symbol(sym):
    """Return assembler-safe label for a TBD symbol, or None to skip it.
    Linker directive symbols ($ld$install_name$os5.0$/...) contain paths and
    must not be emitted as labels."""
    if sym.startswith('$ld$'):
        return None
    s = sym if sym.startswith('_') or sym.startswith('$') else '_' + sym
    if not _SYM_RE.match(s):
        return None
    return s


def run(cmd, **kw):
    print('+', ' '.join(str(c) for c in cmd), flush=True)
    subprocess.run([str(c) for c in cmd], check=True, **kw)


def parse_tbd(path):
    raw = path.read_text(encoding='utf-8', errors='replace')
    # Strip YAML tags like !tapi-tbd, !tapi-tbd-v4 so PyYAML safe_load works.
    cleaned = re.sub(r'!tapi[-A-Za-z0-9_]*', '', raw)
    docs = [d for d in yaml.safe_load_all(cleaned) if isinstance(d, dict)]
    install_name = None
    symbols = set()
    reexports = set()
    _objc_prefix = {
        'objc-eh-types': '_OBJC_EHTYPE_$_',
        'objc-ivars': '_OBJC_IVAR_$_',
        'objc-protocols': '_OBJC_PROTOCOL_$_',
    }

    def collect_libs(node):
        if isinstance(node, str):
            reexports.add(node)
        elif isinstance(node, dict):
            for k, v in node.items():
                kl = str(k).lower().replace('_', '-')
                if kl in ('libraries', 'reexports', 're-exports') and isinstance(v, list):
                    for s in v:
                        if isinstance(s, str) and s:
                            reexports.add(s)
                else:
                    collect_libs(v)
        elif isinstance(node, list):
            for item in node:
                collect_libs(item)

    def collect(node):
        nonlocal install_name
        if isinstance(node, dict):
            for k, v in node.items():
                kl = str(k).lower().replace('_', '-')
                if kl == 'install-name' and isinstance(v, str) and not install_name:
                    install_name = v
                elif kl == 'reexported-libraries':
                    collect_libs(v)
                elif kl in ('symbols', 'weak-symbols', 'thread-local-symbols') and isinstance(v, list):
                    for s in v:
                        if isinstance(s, str) and s and not s.startswith('.'):
                            symbols.add(s)
                        elif isinstance(s, dict) and 'name' in s:
                            symbols.add(str(s['name']))
                elif kl == 'objc-classes' and isinstance(v, list):
                    for s in v:
                        if isinstance(s, str) and s:
                            symbols.add('_OBJC_CLASS_$_' + s)
                            symbols.add('_OBJC_METACLASS_$_' + s)
                elif kl in _objc_prefix and isinstance(v, list):
                    pref = _objc_prefix[kl]
                    for s in v:
                        if isinstance(s, str) and s:
                            symbols.add(pref + s)
                elif isinstance(v, (dict, list)):
                    collect(v)
        elif isinstance(node, list):
            for item in node:
                collect(item)

    for doc in docs:
        collect(doc)
        for t in doc.get('targets', []) if isinstance(doc.get('targets'), list) else []:
            if isinstance(t, dict):
                for key in ('symbols', 'weak-symbols'):
                    vals = t.get(key)
                    if isinstance(vals, list):
                        for s in vals:
                            if isinstance(s, str) and s:
                                symbols.add(s)
    if not install_name:
        return None, sorted(symbols), sorted(reexports)
    return install_name, sorted(symbols), sorted(reexports)


def patch_macho_arm64e(path):
    """ld64.lld records CPU_SUBTYPE_ARM64_ALL for -arch arm64e; ld64 refuses to link
    arm64e targets against arm64 dylibs, so stamp the arm64e (ptrauth ABI) subtype."""
    p = Path(path)
    data = bytearray(p.read_bytes())
    if len(data) < 32 or data[:4] != b'\xcf\xfa\xed\xfe':
        return False
    cputype = int.from_bytes(data[4:8], 'little')
    if cputype != 0x0100000c:
        return False
    subtype = 0x80000002
    if int.from_bytes(data[8:12], 'little') == subtype:
        return True
    data[8:12] = subtype.to_bytes(4, 'little')
    p.write_bytes(data)
    return True


def compile_stub_dylib(install_name, symbols, out_dylib, work, seed=''):
    out_dylib.parent.mkdir(parents=True, exist_ok=True)
    h = hashlib.sha256((seed + '\n' + install_name + '\n' + '\n'.join(symbols)).encode()).hexdigest()[:20]
    asm_path = work / f'{h}.s'
    obj_path = work / f'{h}.o'
    lines = ['.text', '.p2align 3']
    labels = []
    for sym in symbols:
        s = asm_symbol(sym)
        if s:
            labels.append(s)
    labels = list(dict.fromkeys(labels))
    if labels:
        for s in labels:
            lines.append(f'.globl {s}')
            lines.append(f'{s}:')
            lines.append('    .quad 0')
    else:
        lines.append('Lstub_zero:')
        lines.append('    .quad 0')
    asm_path.write_text('\n'.join(lines) + '\n')
    run([REAL_CLANG, '-target', 'arm64e-apple-ios16.0', '-c', str(asm_path), '-o', str(obj_path)])
    link_args = ['-dylib', '-arch', 'arm64e', '-platform_version', 'ios', '16.0', '16.0',
                 '-install_name', install_name, '-o', str(out_dylib), str(obj_path)]
    if LD64_LLD:
        try:
            run([LD64_LLD] + link_args)
            patch_macho_arm64e(out_dylib)
            return
        except subprocess.CalledProcessError:
            print('ld64.lld failed; falling back to CLT ld', flush=True)
            if out_dylib.exists():
                out_dylib.unlink()
    run([LD] + link_args)


XPC_HEADER = r'''#ifndef __XPC_XPC_H__
#define __XPC_XPC_H__
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <dispatch/dispatch.h>
#ifndef XPC_EXPORT
#define XPC_EXPORT extern
#endif
#ifndef XPC_RETURNS_RETAINED
#define XPC_RETURNS_RETAINED
#endif
#ifndef XPC_RETURNS_NOT_RETAINED
#define XPC_RETURNS_NOT_RETAINED
#endif
#ifndef XPC_API_AVAILABLE
#define XPC_API_AVAILABLE(...)
#endif
#ifndef XPC_SWIFT_UNAVAILABLE
#define XPC_SWIFT_UNAVAILABLE(...)
#endif
#ifdef __cplusplus
extern "C" {
#endif
typedef void *xpc_object_t;
typedef xpc_object_t xpc_connection_t;
typedef xpc_object_t xpc_endpoint_t;
typedef struct _xpc_type_s *xpc_type_t;
typedef void (^xpc_handler_t)(xpc_object_t object);
extern const struct _xpc_type_s _xpc_type_dictionary;
extern const struct _xpc_type_s _xpc_type_connection;
extern const struct _xpc_type_s _xpc_type_endpoint;
extern const struct _xpc_type_s _xpc_type_string;
extern const struct _xpc_type_s _xpc_type_array;
extern const struct _xpc_type_s _xpc_type_int64;
extern const struct _xpc_type_s _xpc_type_bool;
extern const struct _xpc_type_s _xpc_type_uint64;
extern const struct _xpc_type_s _xpc_type_double;
extern const struct _xpc_type_s _xpc_type_error;
#define XPC_TYPE_DICTIONARY   (&_xpc_type_dictionary)
#define XPC_TYPE_CONNECTION   (&_xpc_type_connection)
#define XPC_TYPE_ENDPOINT     (&_xpc_type_endpoint)
#define XPC_TYPE_STRING       (&_xpc_type_string)
#define XPC_TYPE_ARRAY        (&_xpc_type_array)
#define XPC_TYPE_INT64        (&_xpc_type_int64)
#define XPC_TYPE_BOOL         (&_xpc_type_bool)
#define XPC_TYPE_UINT64       (&_xpc_type_uint64)
#define XPC_TYPE_DOUBLE       (&_xpc_type_double)
#define XPC_TYPE_ERROR        (&_xpc_type_error)
#define XPC_CONNECTION_MACH_SERVICE_LISTENER (1ULL << 0)
#define XPC_CONNECTION_MACH_SERVICE_PER_USER (1ULL << 1)
#define XPC_ERROR_CONNECTION_INTERRUPTED ((xpc_object_t)5)
#define XPC_ERROR_CONNECTION_INVALID ((xpc_object_t)6)
#define XPC_ERROR_CONNECTION_INVALIDATED ((xpc_object_t)7)
extern xpc_type_t xpc_get_type(xpc_object_t object);
extern xpc_object_t xpc_dictionary_create(const char * const *keys, const xpc_object_t *values, size_t count);
extern xpc_object_t xpc_dictionary_create_reply(xpc_object_t original);
extern const char *xpc_dictionary_get_string(xpc_object_t xdict, const char *key);
extern xpc_object_t xpc_dictionary_get_value(xpc_object_t xdict, const char *key);
extern int64_t xpc_dictionary_get_int64(xpc_object_t xdict, const char *key);
extern uint64_t xpc_dictionary_get_uint64(xpc_object_t xdict, const char *key);
extern void xpc_dictionary_set_int64(xpc_object_t xdict, const char *key, int64_t value);
extern void xpc_dictionary_set_uint64(xpc_object_t xdict, const char *key, uint64_t value);
extern void xpc_dictionary_set_bool(xpc_object_t xdict, const char *key, bool value);
extern void xpc_dictionary_set_string(xpc_object_t xdict, const char *key, const char *string);
extern void xpc_dictionary_set_value(xpc_object_t xdict, const char *key, xpc_object_t value);
extern xpc_connection_t xpc_dictionary_get_remote_connection(xpc_object_t xdict);
extern void xpc_connection_send_message(xpc_connection_t connection, xpc_object_t message);
extern void xpc_connection_send_message_with_reply(xpc_connection_t connection, xpc_object_t message, dispatch_queue_t replyq, xpc_handler_t handler);
extern xpc_object_t xpc_connection_send_message_with_reply_sync(xpc_connection_t connection, xpc_object_t message);
extern xpc_connection_t xpc_connection_create_mach_service(const char *name, dispatch_queue_t targetq, uint64_t flags);
extern xpc_connection_t xpc_connection_create(const char *name, dispatch_queue_t targetq);
extern xpc_endpoint_t xpc_endpoint_create(xpc_connection_t connection);
extern xpc_connection_t xpc_connection_create_from_endpoint(xpc_endpoint_t endpoint);
extern void xpc_connection_set_target_queue(xpc_connection_t connection, dispatch_queue_t targetq);
extern void xpc_connection_set_event_handler(xpc_connection_t connection, xpc_handler_t handler);
extern void xpc_connection_resume(xpc_connection_t connection);
extern void xpc_connection_suspend(xpc_connection_t connection);
extern void xpc_connection_activate(xpc_connection_t connection);
extern void xpc_connection_cancel(xpc_connection_t connection);
extern void xpc_release(xpc_object_t object);
extern xpc_object_t xpc_retain(xpc_object_t object);
#ifdef __cplusplus
}
#endif
#endif
'''


def install_extra_headers(dst):
    """Theos SDK omits a few headers (e.g. xpc/xpc.h); provide minimal declarations."""
    inc = dst / 'usr/include'
    xpc_dir = inc / 'xpc'
    xpc_dir.mkdir(parents=True, exist_ok=True)
    xpc_h = xpc_dir / 'xpc.h'
    xpc_h.write_text(XPC_HEADER)


def main():
    src = Path(sys.argv[1]).resolve()
    dst = Path(sys.argv[2]).resolve()
    work = Path(os.environ.get('RUNNER_TEMP', '/tmp')) / 'sdk-stub-work'
    work.mkdir(parents=True, exist_ok=True)
    backup = work.parent / 'tbd-backup'
    if dst.exists() and (dst / 'usr/lib/libSystem.dylib').is_file():
        print(f'SDK already converted: {dst}')
    else:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(src, dst, dirs_exist_ok=True, symlinks=True)
        tbd_files = sorted(dst.rglob('*.tbd'))
        print(f'Found {len(tbd_files)} .tbd files to convert', flush=True)
        from concurrent.futures import ThreadPoolExecutor

        jobs = []
        for tbd in tbd_files:
            rel = tbd.relative_to(dst)
            parts = rel.parts
            fw_idx = next((i for i, p in enumerate(parts) if p.endswith('.framework')), None)
            if fw_idx is not None and tbd.name == parts[fw_idx][:-len('.framework')] + '.tbd':
                out_dylib = dst.joinpath(*parts[:fw_idx + 1]) / parts[fw_idx][:-len('.framework')]
            elif tbd.suffix == '.tbd':
                out_dylib = tbd.with_suffix('.dylib')
            else:
                out_dylib = tbd.parent / (tbd.name[:-4])
            jobs.append((tbd, rel, out_dylib))

        workers = min(8, (os.cpu_count() or 4))

        # Phase 1: parse every tbd (and collect objc-classes / ivars / reexported-libraries).
        parsed = {}
        rel_by_key = {}
        name_map = {}
        for tbd in tbd_files:
            rel = tbd.relative_to(dst).as_posix()
            noext = rel[:-4] if rel.endswith('.tbd') else rel
            rel_by_key.setdefault(noext, tbd)
            name_map.setdefault(noext.rsplit('/', 1)[-1], tbd)
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futs = {ex.submit(parse_tbd, tbd): tbd for tbd, _, _ in jobs}
            for fut in futs:
                tbd = futs[fut]
                parsed[tbd] = fut.result()

        def resolve_lib(lib):
            k = lib.lstrip('/')
            base = k.rsplit('/', 1)[-1]
            if base.endswith('.dylib'):
                base = base[:-6]
            cands = [k]
            if k.endswith('.dylib'):
                cands.append(k[:-6])
            if base:
                cands.append(base)
            for c in cands:
                if c in rel_by_key:
                    return rel_by_key[c]
            for c in cands:
                stem = c.rsplit('/', 1)[-1]
                if '.' in stem:
                    pre = stem.rsplit('.', 1)[0]
                    if pre in name_map:
                        return name_map[pre]
                if c in name_map:
                    return name_map[c]
            return None

        extra_cache = {}
        missing_reexports = set()

        def gathered(tbd, stack=()):
            if tbd in extra_cache:
                return extra_cache[tbd]
            _inst, syms, reex = parsed.get(tbd, (None, [], []))
            out = set(syms)
            for lib in reex:
                dep = resolve_lib(lib)
                if dep is None:
                    missing_reexports.add(lib)
                elif dep != tbd and dep not in stack:
                    out |= gathered(dep, stack + (tbd,))
            extra_cache[tbd] = out
            return out

        with_reexport = sum(1 for t, v in parsed.items() if v[2])
        print(f'Parsed {len(parsed)} tbds; {with_reexport} declare reexported-libraries', flush=True)

        def convert_one(job):
            tbd, rel, out_dylib = job
            install_name, symbols, reex = parsed[tbd]
            if reex:
                symbols = sorted(gathered(tbd))
            if not install_name:
                install_name = '/usr/lib/' + out_dylib.name
            if not out_dylib.exists():
                compile_stub_dylib(install_name, symbols, out_dylib, work, str(rel))
            return rel

        converted = 0
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futs = [ex.submit(convert_one, j) for j in jobs]
            for fut in futs:
                rel = fut.result()
                converted += 1
                if converted % 250 == 0:
                    print(f'  converted {converted}/{len(jobs)}', flush=True)
        if missing_reexports:
            print(f'WARNING unresolved reexported-libraries ({len(missing_reexports)}): '
                  + ', '.join(sorted(missing_reexports)[:10]), flush=True)
        # Move .tbd files out of SDK after all conversions finished
        for tbd, rel, _ in jobs:
            bpath = backup / rel
            bpath.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(tbd), str(bpath))
        print(f'Converted {converted} stub dylibs', flush=True)

    install_extra_headers(dst)

    # Aliases commonly sought by -l flags
    usr_lib = dst / 'usr/lib'
    for target_name, link_name in (
        ('libSystem.dylib', 'libSystem.B.dylib'),
        ('libSystem.B.dylib', 'libSystem.dylib'),
        ('libobjc.A.dylib', 'libobjc.dylib'),
        ('libobjc.dylib', 'libobjc.A.dylib'),
        ('libc++.1.dylib', 'libc++.dylib'),
        ('libc++.dylib', 'libc++.1.dylib'),
    ):
        t = usr_lib / target_name
        l = usr_lib / link_name
        if t.is_file() and not l.exists():
            shutil.copy2(t, l)

    # Ensure crt1.o and Scrt1.o exist (minimal arm64 _start calling _main then exit)
    crt_asm = work / 'crt1.s'
    crt_asm.write_text(
        '.text\n.p2align 2\n.globl _start\n_start:\n'
        '    mov x29, #0\n'
        '    ldr w0, [sp]\n'
        '    add x1, sp, #8\n'
        '    bl _main\n'
        '    mov x16, #1\n'
        '    svc #0x80\n'
    )
    crt_o = work / 'crt1.o'
    run([REAL_CLANG, '-target', 'arm64e-apple-ios16.0', '-c', str(crt_asm), '-o', str(crt_o)])
    usr_lib.mkdir(parents=True, exist_ok=True)
    for name in ('crt1.o', 'Scrt1.o', 'crt1.1.o', 'Scrt1.1.o'):
        shutil.copy2(crt_o, usr_lib / name)

    # Compile minimal compiler-rt builtins and place into clang resource dirs
    bsrc = work / 'builtins.c'
    bsrc.write_text(
        'int __is_platform_version_at_least(int p, unsigned long a, unsigned long b, unsigned long c) '
        '{ (void)p; (void)a; (void)b; (void)c; return 1; }\n'
    )
    bo = work / 'builtins.o'
    run([REAL_CLANG, '-target', 'arm64e-apple-ios16.0', '-c', str(bsrc), '-o', str(bo)])
    ba = work / 'libbuiltins.a'
    if ba.exists():
        ba.unlink()
    llvm_ar = '/usr/lib/llvm-18/bin/llvm-ar'
    if not Path(llvm_ar).is_file():
        llvm_ar = shutil.which('llvm-ar-18') or shutil.which('llvm-ar')
    run([llvm_ar, 'rcs', str(ba), str(bo)])

    res_dir = subprocess.check_output([REAL_CLANG, '-print-resource-dir'], text=True).strip()
    res_dirs = {Path(res_dir), Path('/opt/unixnu-linux/llvm/lib/clang') }
    # Also find versioned resource dirs under /opt/unixnu-linux/llvm/lib/clang/*
    clang_root = Path('/opt/unixnu-linux/llvm/lib/clang')
    if clang_root.is_dir():
        for sub in clang_root.iterdir():
            if sub.is_dir():
                res_dirs.add(sub)
    for rd in res_dirs:
        for sub in ('lib', 'lib/darwin'):
            d = rd / sub
            d.mkdir(parents=True, exist_ok=True)
            for name in ('libclang_rt.ios.a', 'libclang_rt.iossim.a', 'libclang_rt.osx.a'):
                shutil.copy2(ba, d / name)
    print('Installed libclang_rt stubs into clang resource dirs', flush=True)


if __name__ == '__main__':
    main()
