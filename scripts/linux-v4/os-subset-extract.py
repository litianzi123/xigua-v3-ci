#!/usr/bin/env python3
"""Extract the small OS filesystem subset needed by V4 runtime on Linux (no hdiutil).

Uses apfs-fuse (preferred, random access on plain APFS DMG) or `ipsw extract --files`,
falling back to kernel loop mount. Verifies SHA-256 pins for all four AppSync PINS.
"""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys

PINS = {
    'usr/libexec/installd': '5c80de3423681dec4c8c16dce4d8dd86d26039e8d29639b8b2cd1f53d187aac1',
    'usr/libexec/backboardd': 'fbba7fd2925990dd859b24629ecab5cdbf6f2fac8c1c357ec0f9e412ded75559',
    'System/Library/PrivateFrameworks/MobileInstallation.framework/XPCServices/com.apple.MobileInstallationHelperService.xpc/com.apple.MobileInstallationHelperService': '154bb529fd044777c0f823740955f65b0ba96a169d3953df5d117e9b8b5e1914',
    'System/Library/CoreServices/SpringBoard.app/SpringBoard': '85dfb1b386ee009dfc0b7eb914c66aa7646d062254d18881a99647b55d7ffaee',
}

FILES = [
    'usr/sbin/bluetoothd',
    'usr/libexec/installd',
    'usr/libexec/backboardd',
    'System/Library/xpc/launchd.plist',
] + list(PINS.keys())

DIRS = [
    'System/Library/PrivateFrameworks/MobileInstallation.framework/XPCServices/com.apple.MobileInstallationHelperService.xpc',
    'System/Library/CoreServices/SpringBoard.app',
]

# Also keep helper main executable relative name lookup flexible (PINS key uses helper bundle binary name)
HELPER_DIR = DIRS[0]


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def find_apfs_root(mnt):
    mnt = Path(mnt)
    for cand in [mnt] + [p for p in mnt.glob('*') if p.is_dir()] + [p for p in mnt.glob('*/*') if p.is_dir()]:
        if (cand / 'usr/sbin/bluetoothd').is_file() and (cand / 'System/Library/xpc/launchd.plist').is_file():
            return cand
    return None


def copy_subset(src_root, dst_root):
    src_root, dst_root = Path(src_root), Path(dst_root)
    dst_root.mkdir(parents=True, exist_ok=True)
    for rel in FILES:
        s = src_root / rel
        if not s.is_file():
            raise RuntimeError(f'missing file in OS root: {s}')
        d = dst_root / rel
        d.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(s, d)
    for rel in DIRS:
        s = src_root / rel
        if not s.is_dir():
            raise RuntimeError(f'missing dir in OS root: {s}')
        shutil.copytree(s, dst_root / rel, dirs_exist_ok=True, symlinks=True)


def try_apfs_fuse(dmg, out):
    bin_path = shutil.which('apfs-fuse') or '/usr/bin/apfs-fuse'
    if not Path(bin_path).is_file():
        return False
    mnt = Path('/tmp/xiguan-apfs-mnt')
    subprocess.run(['sudo', 'mkdir', '-p', str(mnt)], check=True)
    print(f'[os-subset] mounting {dmg} with apfs-fuse at {mnt}', flush=True)
    rc = subprocess.run(['sudo', bin_path, '-o', 'ro,allow_other', str(dmg), str(mnt)]).returncode
    try:
        if rc != 0:
            print(f'[os-subset] apfs-fuse returned {rc}', flush=True)
            return False
        root = find_apfs_root(mnt)
        if root is None:
            print('[os-subset] apfs-fuse mounted but could not find root volume layout', flush=True)
            return False
        print(f'[os-subset] apfs root found: {root}', flush=True)
        # Temporarily disable strict PINS path assumption: copy generic items first
        tmp_out = out.parent / (out.name + '.rawcopy')
        if tmp_out.exists():
            shutil.rmtree(tmp_out)
        tmp_out.mkdir(parents=True)
        copy_generic(root, tmp_out)
        move_into_place(tmp_out, out)
        return True
    finally:
        subprocess.run(['sudo', 'umount', str(mnt)], check=False)
        subprocess.run(['sudo', 'fusermount', '-u', str(mnt)], check=False)


def src_root_dir(p):
    return Path(p)


def copy_generic(root, tmp_out):
    for rel in FILES:
        s = Path(root) / rel
        if s.is_file():
            d = Path(tmp_out) / rel
            d.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(s, d)
    # Copy helper directory by discovering its main executable name from PINS hash
    for drel in DIRS:
        s = Path(root) / drel
        if s.is_dir():
            shutil.copytree(s, Path(tmp_out) / drel, dirs_exist_ok=True, symlinks=True)


def move_into_place(tmp_out, out):
    # Ensure PINS paths (especially helper main binary name) are exact
    helper_dir = Path(tmp_out) / HELPER_DIR
    helper_pin_rel = [k for k in PINS if k.startswith(HELPER_DIR + '/')][0]
    expected_helper_bin = Path(helper_pin_rel).name
    if not (helper_dir / expected_helper_bin).is_file() and helper_dir.is_dir():
        # Find executable matching pin sha256
        for f in helper_dir.iterdir():
            if f.is_file() and sha256_file(f) == PINS[helper_pin_rel]:
                shutil.copy2(f, helper_dir / expected_helper_bin)
                break
    if out.exists():
        shutil.rmtree(out)
    shutil.move(str(tmp_out), str(out))


def try_ipsw_extract(dmg, out):
    ipsw_bin = shutil.which('ipsw')
    if not ipsw_bin:
        return False
    tmp_out = Path(os.environ.get('RUNNER_TEMP', '/tmp')) / 'ipsw-extract-os-subset'
    if tmp_out.exists():
        shutil.rmtree(tmp_out)
    tmp_out.mkdir(parents=True)
    pattern = (
        r'^(usr/sbin/bluetoothd|usr/libexec/installd|usr/libexec/backboardd'
        r'|System/Library/xpc/launchd\.plist'
        r'|System/Library/PrivateFrameworks/MobileInstallation\.framework/XPCServices/com\.apple\.MobileInstallationHelperService\.xpc(/.*)?'
        r'|System/Library/CoreServices/SpringBoard\.app(/.*)?)$'
    )
    print('[os-subset] trying ipsw extract --files', flush=True)
    try:
        subprocess.run([ipsw_bin, 'extract', '--files', '--pattern', pattern, '-o', str(tmp_out), str(dmg)],
                       check=True, timeout=300)
    except Exception as exc:
        print(f'[os-subset] ipsw extract failed: {exc}', flush=True)
        return False
    root = find_apfs_root(tmp_out)
    if root is None:
        print('[os-subset] ipsw extract finished but subset root not found', flush=True)
        return False
    move_into_place(root, out)
    return True


def main():
    dmg = Path(sys.argv[1]).resolve()
    out = Path(sys.argv[2]).resolve()
    if not dmg.is_file():
        raise SystemExit(f'OS DMG not found: {dmg}')
    if out.exists() and (out / 'usr/sbin/bluetoothd').is_file():
        print(f'[os-subset] already present at {out}', flush=True)
    else:
        ok = try_apfs_fuse(dmg, out)
        if not ok:
            ok = try_ipsw_extract(dmg, out)
        if not ok:
            raise SystemExit('[os-subset] all extraction methods failed')

    # Hard verification of pins and required files
    helper_dir = out / HELPER_DIR
    expected_helper_bin = Path([k for k in PINS if k.startswith(HELPER_DIR + '/')][0]).name
    helper_bin = helper_dir / expected_helper_bin
    if not helper_bin.is_file():
        for f in helper_dir.iterdir() if helper_dir.is_dir() else []:
            if f.is_file() and sha256_file(f) == PINS[[k for k in PINS if k.startswith(HELPER_DIR + '/')][0]]:
                shutil.copy2(f, helper_bin)
                break

    for rel in ('usr/sbin/bluetoothd', 'usr/libexec/installd', 'usr/libexec/backboardd',
                'System/Library/xpc/launchd.plist', str(helper_bin.relative_to(out)),
                'System/Library/CoreServices/SpringBoard.app/SpringBoard'):
        p = out / rel
        if not p.is_file():
            raise SystemExit(f'[os-subset] required file missing after extraction: {rel}')

    for rel, want in PINS.items():
        p = out / rel
        got = sha256_file(p)
        if got != want:
            raise SystemExit(f'[os-subset] PINS sha256 mismatch for {rel}: got {got} want {want}')
        print(f'[os-subset] PIN OK {rel} sha256={got}', flush=True)
    print('[os-subset] ALL PINS AND FILES VERIFIED', flush=True)


if __name__ == '__main__':
    main()
