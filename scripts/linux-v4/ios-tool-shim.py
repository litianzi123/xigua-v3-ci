#!/usr/bin/env python3
"""Userspace Darwin tool shim for Linux CI.

Installed as /opt/ios-user-shims/{clang,clang++,xcrun,libtool} (symlinks to this file).
Kernel builds run inside kernel.linux_env where UNIXNU_SDKROOT is set -> we pass through
to UniXNU's own toolchain wrappers without touching any flag, so kernel compilation is
never disturbed. Userspace builds get iOS SDK, Mach-O ld64, llvm-ar and .tbd conversion.
"""
import fcntl
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

CLT = Path('/opt/unixnu-linux/CommandLineTools/usr')
XCT = Path('/opt/unixnu-linux/XcodeDefault.xctoolchain/usr')
REAL_CLANG = '/opt/unixnu-linux/llvm/bin/clang'
LD = str(CLT / 'bin/ld')


def find_ld64_lld():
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
SDK = Path('/opt/ios-stub-sdk')
STUB_CACHE = Path('/tmp/unixnu-tbd-stubs')
LLVM_BIN = Path('/usr/lib/llvm-18/bin')
SELF_DIR = '/opt/ios-user-shims'


def in_kernel_env():
    return bool(os.environ.get('UNIXNU_SDKROOT'))


def exec_tool(path, args):
    os.execv(str(path), [str(path)] + list(args))


def resolve_tool(name, user_mode):
    """Return absolute path for a tool name."""
    if name in ('clang', 'clang++'):
        if in_kernel_env():
            return str(CLT / 'bin' / name)
        return str(Path(SELF_DIR) / name)
    if name == 'libtool':
        p = CLT / 'bin/libtool'
        if p.is_file():
            return str(p)
    if name == 'ar':
        # Prefer llvm-ar-18 (always produces Mach-O compatible symbol tables)
        p = LLVM_BIN / 'llvm-ar'
        if p.is_file():
            return str(p)
    if name == 'ranlib':
        p = LLVM_BIN / 'llvm-ranlib'
        if p.is_file():
            return str(p)
    for d in [CLT / 'bin', XCT / 'bin', LLVM_BIN]:
        cand = d / name
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    # Fallback on PATH excluding self dir for xcrun/clang loops
    for d in os.environ.get('PATH', '/usr/bin:/bin').split(':'):
        if not d or os.path.abspath(d) == os.path.abspath(SELF_DIR):
            continue
        cand = Path(d) / name
        if cand.is_file() and os.access(cand, os.X_OK):
            if name in ('ar', 'ranlib') and 'llvm' not in str(cand):
                continue  # never return GNU /usr/bin/ar
            return str(cand)
    return shutil.which(name) or name


def patch_macho_arm64e(path):
    """ld64.lld stamps -arch arm64e output with CPU_SUBTYPE_ARM64_ALL; ld64 rejects
    linking arm64e targets against arm64 dylibs, so rewrite the header subtype."""
    p = Path(path)
    data = bytearray(p.read_bytes())
    if len(data) < 32 or data[:4] != b'\xcf\xfa\xed\xfe':
        return False
    if int.from_bytes(data[4:8], 'little') != 0x0100000c:
        return False
    subtype = 0x80000002
    if int.from_bytes(data[8:12], 'little') != subtype:
        data[8:12] = subtype.to_bytes(4, 'little')
        p.write_bytes(data)
    return True


def collect_symbols_from_tbd(tbd_path):
    import yaml
    raw = Path(tbd_path).read_text(encoding='utf-8', errors='replace')
    cleaned = re.sub(r'!tapi[-A-Za-z0-9_]*', '', raw)
    install_name = None
    symbols = set()
    docs = [d for d in yaml.safe_load_all(cleaned) if isinstance(d, dict)]

    def walk(node):
        nonlocal install_name
        if isinstance(node, dict):
            for k, v in node.items():
                kl = str(k).lower()
                if kl in ('install-name', 'install_name') and isinstance(v, str) and not install_name:
                    install_name = v
                elif kl in ('symbols', 'weak-symbols', 'weak_symbols') and isinstance(v, list):
                    for s in v:
                        if isinstance(s, str) and s:
                            symbols.add(s)
                        elif isinstance(s, dict) and 'name' in s:
                            symbols.add(str(s['name']))
                else:
                    walk(v)
        elif isinstance(node, list):
            for it in node:
                walk(it)

    for d in docs:
        walk(d)
    return install_name, sorted(symbols)


def tbd_to_dylib(tbd_arg):
    p = Path(tbd_arg)
    if not p.is_file():
        # .tbd may have been moved out of SDK after conversion; map to corresponding stub dylib
        if tbd_arg.endswith('.tbd'):
            dy = p.with_suffix('.dylib')
            if dy.is_file():
                return str(dy)
            # framework Foo.framework/Foo.tbd -> Foo.framework/Foo
            if '.framework/' in tbd_arg:
                base = tbd_arg[:-4]
                if Path(base).is_file():
                    return base
            # try sysroot prefix
            sysroot_rel = tbd_arg.lstrip('/')
            cand = SDK / sysroot_rel
            if cand.is_file():
                return tbd_to_dylib(str(cand))
            if cand.with_suffix('.dylib').is_file():
                return str(cand.with_suffix('.dylib'))
        return tbd_arg  # let linker report missing file clearly

    STUB_CACHE.mkdir(parents=True, exist_ok=True)
    raw = p.read_bytes()
    h = hashlib.sha256(str(p.resolve()).encode() + b'\x00' + raw).hexdigest()[:24]
    out_dylib = STUB_CACHE / f'{h}.dylib'
    lock_path = STUB_CACHE / f'{h}.lock'
    with open(lock_path, 'w') as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        if out_dylib.is_file() and out_dylib.stat().st_size > 0:
            return str(out_dylib)
        install_name, symbols = collect_symbols_from_tbd(p)
        if not install_name:
            install_name = '/usr/lib/' + p.with_suffix('.dylib').name
        asm_path = STUB_CACHE / f'{h}.s'
        obj_path = STUB_CACHE / f'{h}.o'
        sym_re = re.compile(r'^[A-Za-z_.$][A-Za-z0-9_.$]*$')
        labels = []
        for sym in symbols:
            if sym.startswith('$ld$'):
                continue
            s = sym if sym.startswith('_') or sym.startswith('$') else '_' + sym
            if sym_re.match(s):
                labels.append(s)
        labels = list(dict.fromkeys(labels))
        lines = ['.text', '.p2align 3']
        if labels:
            for s in labels:
                lines += [f'.globl {s}', f'{s}:', '    .quad 0']
        else:
            lines += ['Lzero:', '    .quad 0']
        asm_path.write_text('\n'.join(lines) + '\n')
        subprocess.run([REAL_CLANG, '-target', 'arm64e-apple-ios16.0', '-c', str(asm_path), '-o', str(obj_path)], check=True)
        link_args = ['-dylib', '-arch', 'arm64e', '-platform_version', 'ios', '16.0', '16.0',
                     '-install_name', install_name, '-o', str(out_dylib), str(obj_path)]
        linked = False
        if LD64_LLD:
            try:
                subprocess.run([LD64_LLD] + link_args, check=True)
                patch_macho_arm64e(out_dylib)
                linked = True
            except subprocess.CalledProcessError:
                if out_dylib.exists():
                    out_dylib.unlink()
        if not linked:
            subprocess.run([LD] + link_args, check=True)
    return str(out_dylib)


def run_clang(argv, plusplus=False):
    real = REAL_CLANG
    if in_kernel_env():
        target = str(CLT / 'bin' / ('clang++' if plusplus else 'clang'))
        exec_tool(target, argv)

    new_args = []
    i = 0
    is_link = True
    has_sysroot = False
    has_target = False
    while i < len(argv):
        a = argv[i]
        if a in ('-c', '-E', '-S', '-fsyntax-only'):
            is_link = False
        if a in ('-isysroot', '--sysroot'):
            has_sysroot = True
            new_args.append(a)
            if i + 1 < len(argv):
                new_args.append(argv[i + 1])
                i += 2
                continue
        elif a.startswith('-isysroot=') or a.startswith('--sysroot='):
            has_sysroot = True
        if a == '-target' or a == '--target':
            has_target = True
            new_args.append(a)
            if i + 1 < len(argv):
                new_args.append(argv[i + 1])
                i += 2
                continue
        elif a.startswith('-target=') or a.startswith('--target='):
            has_target = True
        if a.startswith('-mmacosx-version-min='):
            i += 1
            continue
        if a == '-mmacosx-version-min':
            i += 2
            continue
        if a.startswith('-fuse-ld'):
            i += 1
            continue
        if a.endswith('.tbd'):
            new_args.append(tbd_to_dylib(a))
            i += 1
            continue
        if a.startswith('-Wl,') and '.tbd' in a:
            parts = a[4:].split(',')
            parts = [tbd_to_dylib(p) if p.endswith('.tbd') else p for p in parts]
            new_args.append('-Wl,' + ','.join(parts))
            i += 1
            continue
        new_args.append(a)
        i += 1

    prefix = [real]
    if not has_target:
        prefix.append('-target')
        prefix.append('arm64e-apple-ios17.0')
    if not has_sysroot:
        prefix += ['-isysroot', str(SDK)]
    # Keep resource headers working with our installed stub libclang_rt
    link_extra = []
    if is_link:
        link_extra = [
            f'-B{SELF_DIR}',
            f'-B{CLT / "bin"}',
            f'--ld-path={LD}',
            f'-L{SDK / "usr/lib"}',
        ]
    full = prefix + link_extra + new_args if is_link else prefix + new_args
    # -B must come before inputs when clang searches for ld; putting link_extra right after target works too.
    # Rebuild cleanly: target/sysroot, then -B/-fuse-ld, then remaining args, then extra lib paths.
    head = prefix
    bflags = [f'-B{SELF_DIR}', f'-B{CLT / "bin"}', f'--ld-path={LD}']
    tail_extra = [f'-L{SDK / "usr/lib"}', '-Wl,-adhoc_codesign'] if is_link else []
    if is_link:
        cxx_link = plusplus or any(
            a.endswith(('.mm', '.cpp', '.cc', '.cxx')) for a in new_args)
        objc_link = any(a.endswith(('.m', '.mm')) for a in new_args)
        if cxx_link:
            tail_extra += ['-lc++', '-lc++abi']
        if objc_link:
            tail_extra += ['-lobjc']
    full = head + bflags + new_args + tail_extra
    # Also ensure SDK usr/lib is searched before system paths for libs (append duplicate -L is harmless)
    full = full + ([f'-L{SDK / "usr/lib"}'] if is_link else [])
    os.execv(real, full)


def handle_xcrun(argv):
    sdk_arg = None
    verbose = 0
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ('-sdk', '--sdk') and i + 1 < len(argv):
            sdk_arg = argv[i + 1]; i += 2; continue
        if a in ('-verbose', '--verbose'):
            verbose = 1; i += 1; continue
        if a in ('-log', '--log', '-toolchain', '--toolchain') and i + 1 < len(argv):
            i += 2; continue
        if a in ('-no-cache', '--no-cache', '-kill-cache', '--kill-cache'):
            i += 1; continue
        if a in ('-f', '-find', '--find'):
            tool = argv[i + 1]
            print(resolve_tool(tool, not in_kernel_env()))
            return 0
        if a in ('-show-sdk-path', '--show-sdk-path'):
            print((os.environ.get('UNIXNU_SDKROOT') or str(SDK)) if in_kernel_env() else str(SDK))
            return 0
        if a in ('-show-sdk-version', '--show-sdk-version', '-show-sdk-platform-version', '--show-sdk-platform-version'):
            print(os.environ.get('UNIXNU_SDK_VERSION', '17.0') if in_kernel_env() else '16.5')
            return 0
        if a in ('-show-sdk-build-version', '--show-sdk-build-version'):
            print(os.environ.get('UNIXNU_SDK_BUILD', '21H461') if in_kernel_env() else '21F79')
            return 0
        if a in ('-show-sdk-platform-path', '--show-sdk-platform-path'):
            print(os.environ.get('UNIXNU_PLATFORM_PATH', str(SDK)) if in_kernel_env() else str(SDK))
            return 0
        if a == '--version':
            print('xcrun version 70 (Linux userspace shim).')
            return 0
        if a.startswith('-'):
            i += 1; continue
        break
    if i >= len(argv):
        return 0
    tool = argv[i]
    rest = argv[i + 1:]
    if tool in ('clang', 'clang++'):
        run_clang(rest, plusplus=(tool == 'clang++'))
        return 0
    path = resolve_tool(tool, not in_kernel_env())
    exec_tool(path, rest)
    return 0


def main():
    prog = Path(sys.argv[0]).name
    argv = sys.argv[1:]
    if prog == 'xcrun':
        return handle_xcrun(argv)
    if prog.startswith('libtool'):
        exec_tool(str(CLT / 'bin/libtool'), argv)
        return 0
    if 'clang' in prog or prog in ('cc', 'c++'):
        plusplus = ('++' in prog) or prog == 'c++'
        run_clang(argv, plusplus=plusplus)
        return 0
    exec_tool(str(Path(SELF_DIR) / 'clang'), argv)
    return 0


if __name__ == '__main__':
    sys.exit(main() or 0)
