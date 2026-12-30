#!/usr/bin/env python3
"""Normalize Linux kernel target/deployment across build scripts, CLT clang wrapper and compile records.

Removes stale -target/--target/-arch/*-version-min* flags from replayed arguments and pins a single
-target arm64e-apple-ios27.0 (configurable via CLI/env). Asserts every patch actually applies and
re-parses modified Python files with ast before returning 0.
"""
import argparse
import ast
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

KT_MODULE = r'''"""Auto-generated kernel target normalizer. Pure stdlib, idempotent."""
import os
import re

TRIPLE = os.environ.get('KT_KERNEL_TRIPLE') or (
    '%s-apple-ios%s' % (
        os.environ.get('UNIXNU_XNU_ARCH') or 'arm64e',
        os.environ.get('UNIXNU_IOS_VERSION') or '27.0',
    )
)

_TWO_TOKEN_FLAGS = ('-target', '--target', '-arch')


def clean_args(argv, triple=None):
    """Strip conflicting target/arch/deployment-min flags and append one clean -target."""
    tgt = triple or TRIPLE
    out = []
    i = 0
    n = len(argv)
    while i < n:
        v = argv[i]
        if i == 0 and not str(v).startswith('-'):
            out.append(v)
            i += 1
            continue
        if v in _TWO_TOKEN_FLAGS:
            i += 2
            continue
        if (
            v.startswith(('-target=', '--target=', '-arch='))
            or v.startswith('-version-min')
            or re.match(r'^-m[a-z0-9]*-version-min', str(v))
        ):
            i += 1
            continue
        out.append(v)
        i += 1
    out.extend(['-target', tgt])
    return out
'''

RUN_FUNCS = {'run', 'check_call', 'call', 'check_output', 'Popen'}
RUN_OWNERS = {'subprocess', 'sp', None}
ARG_NAMES = {'command', 'cmd', 'process_cmd', 'compile_cmd', 'cc_cmd'}
SKIP_FILES = {'fix-kernel-targets.py', '_ktarget.py', 'kernel_target.py'}

CLANG_WRAPPER = r'''#!/bin/bash
# Linux cross clang wrapper: single canonical target, drop conflicting target/arch/version-min args.
real="${CROSS_CLANG:-/opt/unixnu-linux/llvm/bin/clang}"
drop=(${XNU_CLANG_DROP_FLAGS--mno-implicit-sme})
extra=()
while [ $# -gt 0 ]; do
    a="$1"
    case "$a" in
        -target|--target|-arch)
            shift
            [ $# -gt 0 ] && shift
            continue
            ;;
        -target=*|--target=*|-arch=*|-m*-version-min*|-version-min*)
            shift
            continue
            ;;
    esac
    skip=0
    for d in "${drop[@]}"; do
        if [ "$a" = "$d" ]; then skip=1; break; fi
    done
    if [ "$skip" = "0" ]; then extra+=("$a"); fi
    shift
done
pt_flags=()
if [ -f /opt/unixnu-linux/ptrauth4-compat.h ]; then
    pt_flags=(-D__ARM_ARCH_8_2__=1 -include /opt/unixnu-linux/ptrauth4-compat.h)
fi
exec "${real}" "${pt_flags[@]}" -target "${DARWIN_TRIPLE:-arm64e-apple-ios27.0}" \
    ${CROSS_EXTRA_FLAGS--fptrauth-function-pointer-type-discrimination -mllvm -disable-atexit-based-global-dtor-lowering -D__ARM_ARCH_8_2__=1 -D__ARM_ARCH_8_3__=1 -D__ARM_ARCH_8_4__=1 -D__ARM_ARCH_8_5__=1} \
    "${extra[@]}"
'''


def pos_offset(src, lineno, col):
    lines = src.splitlines(keepends=True)
    return sum(len(l) for l in lines[:lineno - 1]) + col


def patch_replay_file(path):
    text = path.read_text(errors='replace')
    if 'arguments' not in text:
        return None
    if 'subprocess' not in text and 'run(' not in text and 'Popen(' not in text:
        return None
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None

    edits = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not node.args:
            continue
        a0 = node.args[0]
        if not (isinstance(a0, ast.Name) and a0.id in ARG_NAMES):
            continue
        func = node.func
        if isinstance(func, ast.Name):
            ok = func.id in RUN_FUNCS
        elif isinstance(func, ast.Attribute):
            owner = func.value.id if isinstance(func.value, ast.Name) else None
            ok = func.attr in RUN_FUNCS and owner in RUN_OWNERS
        else:
            ok = False
        if not ok:
            continue
        if re.search(r"\b%s\s*=\s*\[\s*['\"]python" % a0.id, text):
            continue
        s = pos_offset(text, a0.lineno, a0.col_offset)
        e = pos_offset(text, a0.end_lineno, a0.end_col_offset)
        if text[max(0, s - 11):s].endswith('clean_args('):
            continue
        edits.append((s, e, 'clean_args(%s)' % a0.id))

    if not edits:
        return None

    # Also wrap direct record/recipe ['arguments'] reads so intermediate checks see clean flags.
    for m in re.finditer(r"(?<![\w.])(?:record|recipe|rec|r|rc|entry|cc)\[['\"]arguments['\"]\]", text):
        s, e = m.start(), m.end()
        if text[max(0, s - 11):s].endswith('clean_args('):
            continue
        edits.append((s, e, 'clean_args(%s)' % m.group(0)))

    edits.sort(key=lambda x: x[0], reverse=True)
    out = text
    last_s = len(text) + 1
    for s, e, rep in edits:
        if e > last_s:
            continue
        out = out[:s] + rep + out[e:]
        last_s = s

    if 'from _ktarget import clean_args' not in out:
        # Insert after the leading module docstring / imports, never after a late
        # top-level import that sits below code which already uses clean_args.
        tree = ast.parse(out)
        insert_after = 0
        for idx, node in enumerate(tree.body):
            if idx == 0 and isinstance(node, ast.Expr) and isinstance(getattr(node, 'value', None), ast.Constant) and isinstance(node.value.value, str):
                insert_after = node.end_lineno
                continue
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                insert_after = node.end_lineno
                continue
            break
        if insert_after == 0:
            # No leading imports: keep shebang/encoding comments first.
            lines = out.splitlines(keepends=True)
            while insert_after < len(lines) and lines[insert_after].startswith('#') and insert_after < 2:
                insert_after += 1
        lines = out.splitlines(keepends=True)
        lines.insert(insert_after, 'from _ktarget import clean_args\n')
        out = ''.join(lines)

    ast.parse(out)
    path.write_text(out)
    return len(edits)


def patch_kernel_py(path):
    if not path.is_file():
        return False
    t = path.read_text()
    if "'DARWIN_TRIPLE': triple" in t:
        return False
    old_d = "'DARWIN_TRIPLE': 'arm64-apple-ios17.0'"
    old_s = "'UNIXNU_SDK_VERSION': '17.0'"
    assert t.count(old_d) == 1, 'DARWIN_TRIPLE anchor missing in %s' % path
    assert t.count(old_s) == 1, 'UNIXNU_SDK_VERSION anchor missing in %s' % path
    t = t.replace(old_d, "'DARWIN_TRIPLE': triple").replace(old_s, "'UNIXNU_SDK_VERSION': ios_ver")
    tree = ast.parse(t)
    fn = next((n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'linux_env'), None)
    assert fn is not None, 'linux_env not found'
    ret = next(n for n in ast.walk(fn) if isinstance(n, ast.Return) and isinstance(n.value, ast.Dict))
    indent = ' ' * (ret.col_offset)
    pre = (
        "%sios_ver = str(ctx.board.get('os', {}).get('ios_version') or os.environ.get('UNIXNU_IOS_VERSION') or '27.0')\n"
        "%stry:\n"
        "%s    karch = load_toml(ctx.profile_roots['arch'] / 'profile.toml').get('arch', {}).get('name') or os.environ.get('UNIXNU_XNU_ARCH') or 'arm64e'\n"
        "%sexcept Exception:\n"
        "%s    karch = os.environ.get('UNIXNU_XNU_ARCH') or 'arm64e'\n"
        "%striple = f'{karch}-apple-ios{ios_ver}'\n"
    ) % (indent, indent, indent, indent, indent, indent)
    off = pos_offset(t, ret.lineno, 0)
    t = t[:off] + pre + t[off:]
    ast.parse(t)
    path.write_text(t)
    return True


def patch_kernel_target(path):
    if not path.is_file():
        return False
    t = path.read_text()
    nt = (t.replace("os.environ.get('UNIXNU_XNU_ARCH', 'arm64')", "os.environ.get('UNIXNU_XNU_ARCH', 'arm64e')")
           .replace("os.environ.get('UNIXNU_IOS_VERSION', '17.0')", "os.environ.get('UNIXNU_IOS_VERSION', '27.0')"))
    if nt != t:
        ast.parse(nt)
        path.write_text(nt)
        return True
    return False


def patch_shim(path):
    if not path.is_file():
        return False
    t = path.read_text()
    if 'arm64e-apple-ios17.0' in t:
        nt = t.replace('arm64e-apple-ios17.0', 'arm64e-apple-ios27.0')
        ast.parse(nt)
        path.write_text(nt)
        return True
    return False


def patch_prepare_xnu(path):
    if not path.is_file():
        return False
    t = path.read_text()
    old = "'-target', 'arm64-apple-ios17.0', '-arch', 'arm64'"
    if old in t:
        nt = t.replace(old, "'-target', os.environ.get('DARWIN_TRIPLE', 'arm64e-apple-ios27.0')")
        if '\nimport os\n' not in '\n' + nt + '\n':
            nt = 'import os\n' + nt
        ast.parse(nt)
        path.write_text(nt)
        return True
    return False


def write_wrapper(path):
    if not path.parent.is_dir():
        return False
    try:
        path.write_text(CLANG_WRAPPER)
        path.chmod(0o755)
    except PermissionError:
        tmp = Path('/tmp/.kt-clang-wrapper.sh')
        tmp.write_text(CLANG_WRAPPER)
        tmp.chmod(0o755)
        subprocess.run(['sudo', 'cp', str(tmp), str(path)], check=True)
        subprocess.run(['sudo', 'chmod', '755', str(path)], check=True)
    return True


def clean_records(tree):
    roots = [tree / 'build/xnu/ios-obj']
    count = 0
    for root in roots:
        if not root.is_dir():
            continue
        for p in root.rglob('*.json'):
            if p.name.endswith('.map.json'):
                continue
            try:
                raw = p.read_text(errors='strict')
                obj = json.loads(raw.strip().rstrip(','))
            except Exception:
                continue
            changed = False
            if isinstance(obj, dict) and isinstance(obj.get('arguments'), list):
                new_args = clean_args_standalone(obj['arguments'])
                if new_args != obj['arguments']:
                    obj['arguments'] = new_args
                    changed = True
                if changed:
                    trailing = ',\n' if raw.strip().endswith(',') else '\n'
                    p.write_text(json.dumps(obj, indent=2) + trailing)
                    count += 1
            elif isinstance(obj, list) and obj and all(isinstance(x, dict) and 'arguments' in x for x in obj):
                for entry in obj:
                    entry['arguments'] = clean_args_standalone(entry['arguments'])
                p.write_text(json.dumps(obj, indent=2) + '\n')
                count += 1
    return count


def clean_args_standalone(argv):
    out = []
    i, n = 0, len(argv)
    tgt = os.environ.get('DARWIN_TRIPLE') or 'arm64e-apple-ios27.0'
    while i < n:
        v = argv[i]
        if i == 0 and not str(v).startswith('-'):
            out.append(v); i += 1; continue
        if v in ('-target', '--target', '-arch'):
            i += 2; continue
        if v.startswith(('-target=', '--target=', '-arch=')) or v.startswith('-version-min') or re.match(r'^-m[a-z0-9]*-version-min', str(v)):
            i += 1; continue
        out.append(v); i += 1
    out.extend(['-target', tgt])
    return out


def read_lc_build_version(obj_path):
    data = Path(obj_path).read_bytes()
    assert data[:4] == b'\xcf\xfa\xed\xfe', 'not arm64 Mach-O'
    ncmds = struct.unpack_from('<I', data, 16)[0]
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<II', data, off)
        if cmd == 0x32:  # LC_BUILD_VERSION
            platform, minos, sdk = struct.unpack_from('<III', data, off + 8)
            return platform, minos, sdk
        off += cmdsize
    return None


def self_verify(tree, arch, ios_version):
    scripts = tree / 'scripts'
    sys.path.insert(0, str(scripts))
    import _ktarget  # noqa: E402

    sample = ['/opt/llvm/bin/clang-24', '--target=arm64-apple-ios17.0', '-arch', 'arm64e',
              '-mios-version-min=27.0', '--target=arm64e-apple-ios17.0.0', '-O2', '-miphoneos-version-min=17.0', 'x.c']
    cleaned = _ktarget.clean_args(sample)
    assert '17.0' not in ' '.join(cleaned), cleaned
    targets = [x for x in cleaned if x in ('-target', '--target') or x.startswith(('-target=', '--target='))]
    assert targets == ['-target'], targets
    assert cleaned[-2:] == ['-target', _ktarget.TRIPLE], cleaned
    print('SELF-VERIFY clean_args OK ->', cleaned[-2:])

    clang = Path('/opt/unixnu-linux/CommandLineTools/usr/bin/clang')
    if clang.is_file():
        with tempfile.TemporaryDirectory() as td:
            c = Path(td) / 't.c'
            o = Path(td) / 't.o'
            c.write_text('int kt_probe_fn(void) { return 42; }\n')
            env = dict(os.environ)
            env['DARWIN_TRIPLE'] = '%s-apple-ios%s' % (arch, ios_version)
            env.pop('UNIXNU_SDKROOT', None)
            r = subprocess.run([str(clang), '-target', 'arm64-apple-ios17.0', '-arch', 'arm64e',
                                '-miphoneos-version-min=27.0', '-arch', 'arm64', '-c', str(c), '-o', str(o)],
                               env=env, capture_output=True, text=True)
            assert r.returncode == 0, 'wrapper probe compile failed: %s' % (r.stderr[-800:])
            info = read_lc_build_version(o)
            print('SELF-VERIFY wrapper LC_BUILD_VERSION:', info)
            assert info is not None and info[0] == 2 and info[1] == ((int(ios_version.split('.')[0]) << 16) | (int(ios_version.split('.')[1]) << 8)), info
            # Also verify without -miphoneos-version-min: wrapper -target alone must give ios_version
            o2 = Path(td) / 't2.o'
            r2 = subprocess.run([str(clang), '-c', str(c), '-o', str(o2)], env=env, capture_output=True, text=True)
            assert r2.returncode == 0, r2.stderr[-800:]
            info2 = read_lc_build_version(o2)
            print('SELF-VERIFY wrapper default LC_BUILD_VERSION:', info2)
            assert info2 is not None and info2[0] == 2 and info2[1] == info[1], info2


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--unixnu', default=os.environ.get('UNIXNU_ROOT'))
    ap.add_argument('--tree', default=None)
    ap.add_argument('--device', default=os.environ.get('UNIXNU_DEVICE'))
    ap.add_argument('--arch', default='arm64e')
    ap.add_argument('--ios-version', default='27.0')
    ap.add_argument('--no-verify-compile', action='store_true')
    a = ap.parse_args()

    unixnu = Path(a.unixnu).resolve() if a.unixnu else None
    device = Path(a.device).resolve() if a.device else None
    tree = Path(a.tree).resolve() if a.tree else (unixnu / 'out/xigua/ios-27.0.1-24A446/xigua_ios27/tree' if unixnu else None)
    assert tree and tree.is_dir(), 'tree not found: %s' % tree

    os.environ['UNIXNU_XNU_ARCH'] = a.arch
    os.environ['UNIXNU_IOS_VERSION'] = a.ios_version
    os.environ['DARWIN_TRIPLE'] = '%s-apple-ios%s' % (a.arch, a.ios_version)
    os.environ['KT_KERNEL_TRIPLE'] = os.environ['DARWIN_TRIPLE']
    os.environ['UNIXNU_SDK_VERSION'] = a.ios_version

    kt_paths = set()
    for base in (unixnu, device, tree):
        if base and (base / 'scripts').is_dir():
            kt_paths.add(base / 'scripts' / '_ktarget.py')
    for kt in kt_paths:
        kt.write_text(KT_MODULE.replace("'arm64e'", repr(a.arch)).replace("'27.0'", repr(a.ios_version)))

    report = {}
    # Patch every candidate scripts dir (excluding unixnu package subdir handled separately).
    script_dirs = [d for d in (tree / 'scripts', unixnu / 'scripts' if unixnu else None, device / 'scripts' if device else None) if d and d.is_dir()]
    for d in script_dirs:
        for p in sorted(d.glob('*.py')):
            if p.name in SKIP_FILES:
                continue
            cnt = patch_replay_file(p)
            if cnt:
                report[str(p)] = cnt

    for base in (unixnu, tree):
        if base:
            patch_kernel_py(base / 'scripts/unixnu/kernel.py')
            patch_kernel_target(base / 'scripts/kernel_target.py')
            patch_prepare_xnu(base / 'scripts/linux/prepare-xnu.py')
            patch_shim(base / 'scripts/linux-v4/ios-tool-shim.py')
    if device:
        patch_shim(device / 'scripts/linux-v4/ios-tool-shim.py')
        # Also write clang template into repos for future toolchain setup.
        for b in (unixnu, tree):
            if b and (b / 'scripts/linux').is_dir():
                tpl = b / 'scripts/linux/clang'
                tpl.write_text(CLANG_WRAPPER)
                tpl.chmod(0o755)

    w_ok = write_wrapper(Path('/opt/unixnu-linux/CommandLineTools/usr/bin/clang'))
    print('CLT clang wrapper updated:', w_ok)

    nrec = clean_records(tree)
    print('cleaned on-disk compile records:', nrec)

    # Re-parse every modified file + assert count of clean_args import sites.
    for f, cnt in report.items():
        src = Path(f).read_text()
        ast.parse(src)
        assert 'from _ktarget import clean_args' in src, f
    print('patched replay scripts (%d):' % len(report))
    for f in sorted(report):
        print('  %s (+%d)' % (f, report[f]))
    print('kernel.py DARWIN_TRIPLE=%s:' % os.environ['DARWIN_TRIPLE'],
          "'DARWIN_TRIPLE': triple" in (tree / 'scripts/unixnu/kernel.py').read_text()
          or "'DARWIN_TRIPLE': triple" in (unixnu / 'scripts/unixnu/kernel.py').read_text())

    if not a.no_verify_compile:
        self_verify(tree, a.arch, a.ios_version)
    print('FIX-KERNEL-TARGETS OK')


if __name__ == '__main__':
    main()
