#!/usr/bin/env python3
"""v4-fullstack payload runtime builder: Bluetooth + Wi-Fi (with WCN7850 firmware) + AppleAuthStore (anisetted + compat, no sapd)
+ QcomCellularAgent + AppSync + unified owner launchd cache + owner trust cache."""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import urllib.request
import zlib

import importlib.util

ROOT = Path.cwd()
for cand in (Path(os.environ.get('UNIXNU_ROOT') or ''), Path(os.environ.get('UNIXNU_ROOT') or '') / 'scripts', ROOT / 'scripts'):
    pass

def _load_uni_script_helpers():
    for base in [Path(os.environ['UNIXNU_ROOT'])] if os.environ.get('UNIXNU_ROOT') else []:
        s = base / 'scripts'
        if (s / 'appsync').is_dir() or (s / 'trust-append-module.py').is_file():
            sys.path.insert(0, str(s))
    s = ROOT / 'scripts'
    if s.is_dir() and str(s) not in sys.path:
        sys.path.insert(0, str(s))


_load_uni_script_helpers()
SCRIPT_ROOTS = []
for p in [ROOT / 'scripts']:
    if p.is_dir():
        SCRIPT_ROOTS.append(p)
if os.environ.get('UNIXNU_ROOT'):
    p = Path(os.environ['UNIXNU_ROOT']) / 'scripts'
    if p.is_dir() and p not in SCRIPT_ROOTS:
        SCRIPT_ROOTS.append(p)


def run(*command, **kwargs):
    print('+', ' '.join(str(c) for c in command), flush=True)
    subprocess.run([str(c) for c in command], check=True, **kwargs)


def script(name, *args, **kwargs):
    for root in SCRIPT_ROOTS:
        cand = root / name
        if cand.is_file():
            run(sys.executable, cand, *args, **kwargs)
            return
    run(sys.executable, SCRIPT_ROOTS[0] / name, *args, **kwargs)


@contextlib.contextmanager
def os_mount(image, work):
    # A developer may already have this exact OS mounted for inspection. Reuse
    # only a read-only attachment, and leave its lifetime with its owner.
    info = plistlib.loads(subprocess.check_output(['hdiutil', 'info', '-plist']))
    for entry in info.get('images', []):
        if Path(entry.get('image-path', '')).resolve() != Path(image).resolve():
            continue
        if entry.get('writeable', True):
            raise SystemExit('The IPSW OS image is already attached writable; require an unchanged read-only input')
        mounts = [Path(item['mount-point']) for item in entry.get('system-entities', [])
                  if item.get('mount-point') and (Path(item['mount-point']) / 'sbin/launchd').is_file()]
        if len(mounts) == 1:
            yield mounts[0]
            return
    mount = work / 'os-mount'
    mount.mkdir(parents=True, exist_ok=True)
    attached = plistlib.loads(subprocess.check_output(['hdiutil', 'attach', '-readonly', '-nobrowse',
                                                       '-mountpoint', str(mount), '-plist', str(image)]))
    device = attached['system-entities'][0]['dev-entry']
    try:
        yield mount
    finally:
        run('hdiutil', 'detach', device)




def bundle_cdhash(path, options=()):
    detail = subprocess.run(['codesign', '--display', '--verbose=4', *options, str(path)],
                            check=True, capture_output=True, text=True).stderr
    match = re.search(r'^CDHash=([0-9a-f]{40})$', detail, re.M)
    if not match:
        raise SystemExit('no CDHash for ' + str(path))
    return match[1]


def verified_cdhash(path, detached=None):
    options = ['--detached', str(detached)] if detached else []
    run('codesign', '--verify', '--strict', *options, path)
    return bundle_cdhash(path, options)


def addon_hashes(path, work, system_bundles=(), system_executables=None):
    data = path.read_bytes()
    if data[:8] != b'NGPUADD2' or len(data) < 24 or struct.unpack_from('<Q', data, 16)[0] != len(data):
        raise SystemExit('invalid GPU addon')
    at, executables, system = 24, [], []
    # Unchanged OS bundles keep Apple's signature, which the host's strict check calls obsolete.
    system_prefixes = tuple(f'audio/{name}/' for name in system_bundles)
    for _ in range(struct.unpack_from('<I', data, 8)[0]):
        length, mode, size, packed = struct.unpack_from('<IIQQ', data, at)
        at += 24
        name = data[at:at + length - 1].decode()
        if not 1 < length <= 160 or name.startswith('/') or '..' in Path(name).parts:
            raise SystemExit('invalid addon path')
        at += (length + 7) & ~7
        body = zlib.decompress(data[at:at + packed])
        at += (packed + 7) & ~7
        if len(body) != size:
            raise SystemExit('invalid addon entry size')
        output = work / name
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(body)
        output.chmod(mode & 0o777)
        if body[:4] in (b'\xcf\xfa\xed\xfe', b'\xca\xfe\xba\xbe'):
            unchanged = (system_executables or {}).get(name)
            if unchanged and hashlib.sha256(body).hexdigest() != unchanged:
                raise ValueError('original system executable changed in addon: ' + name)
            (system if unchanged or name.startswith(system_prefixes) else executables).append(output)
    if at != len(data) or not executables:
        raise SystemExit('invalid addon length or no executables')
    hashes = [verified_cdhash(executable) for executable in executables]
    hashes += [bundle_cdhash(executable) for executable in system]
    cache = work / 'xpc/launchd.plist'
    if cache.is_file():
        signature = cache.with_suffix('.plist.sig')
        if not signature.is_file():
            raise SystemExit('owner launchd cache requires its detached signature')
        hashes.append(verified_cdhash(cache, signature))
    return sorted(set(hashes))




def sign_launchd_cache(path):
    """The unchanged OS cache loader checks this signature and its trust hash."""
    signature = path.with_suffix('.plist.sig')
    run('codesign', '--force', '--sign', '-', '--pagesize', '4096',
        '--digest-algorithm', 'sha256', '--identifier', 'org.unixnu.wifi.launchd-cache',
        '--detached', signature, path)
    return dict(cdhash=verified_cdhash(path, signature),
                detached_signature_sha256=hashlib.sha256(signature.read_bytes()).hexdigest())




def merge_launchd_cache_v4(source, daemon_dirs, destination, job_environment=None, job_overrides=None):
    original = plistlib.loads(source.read_bytes())
    merged = plistlib.loads(source.read_bytes())
    jobs = merged['LaunchDaemons']
    added, replaced = [], []
    for d in daemon_dirs:
        if not d or not Path(d).is_dir():
            continue
        for path in sorted(Path(d).glob('*.plist')):
            job = plistlib.loads(path.read_bytes())
            label = job.get('Label') or ''
            if not label.startswith('org.unixnu.'):
                print('WARNING: skipping non org.unixnu. daemon', path, label, flush=True)
                continue
            key = '/System/Library/LaunchDaemons/' + path.name
            if key in jobs:
                replaced.append(key)
            else:
                added.append(key)
            jobs[key] = job
    print(f'launchd merge: added={added} replaced={replaced}', flush=True)
    for label, environment in (job_environment or {}).items():
        matches = [jobs[key] for key, job in jobs.items() if job.get('Label') == label]
        if len(matches) != 1:
            print(f'WARNING: job_environment {label} matched {len(matches)} jobs; skipping', flush=True)
            continue
        if isinstance(environment, dict) and all(isinstance(v, str) for v in environment.values()):
            matches[0].setdefault('EnvironmentVariables', {}).update(environment)
    fields = {'UserName': str, 'EnableTransactions': bool, 'EnablePressuredExit': bool, 'ThrottleInterval': int}
    for label, changes in (job_overrides or {}).items():
        matches = [jobs[key] for key, job in jobs.items() if job.get('Label') == label]
        if len(matches) != 1:
            print(f'WARNING: job_overrides {label} matched {len(matches)} jobs; skipping', flush=True)
            continue
        if not changes or not isinstance(changes, dict) or not set(changes) <= fields.keys():
            print(f'WARNING: unsupported overrides for {label}; skipping', flush=True)
            continue
        matches[0].update(changes)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(plistlib.dumps(merged, fmt=plistlib.FMT_XML, sort_keys=False))
    run('plutil', '-convert', 'binary1', destination)
    assert plistlib.loads(destination.read_bytes()) == merged
    return dict(added=added, replaced=replaced)


def fetch_wifi_firmware(device):
    fw_dir = device / 'firmware/wcn7850'
    mf = fw_dir / 'manifest.json'
    if not mf.is_file():
        print('no wcn7850 manifest.json; skipping pre-download', flush=True)
        return
    info = json.loads(mf.read_text())
    rev = info['revision']
    directory = info.get('directory') or info.get('path') or 'ath12k/WCN7850/hw2.0'
    files = info['files']
    fw_dir.mkdir(parents=True, exist_ok=True)
    for name, exp in files.items():
        dest = fw_dir / name
        want_sha = exp['sha256']
        want_len = exp['bytes']
        if dest.is_file():
            data = dest.read_bytes()
            if len(data) == want_len and hashlib.sha256(data).hexdigest() == want_sha:
                print(f'wifi fw cached ok: {name}', flush=True)
                continue
        urls = [
            f'https://gitlab.com/kernel-firmware/linux-firmware/-/raw/{rev}/{directory}/{name}',
            f'https://raw.githubusercontent.com/kernel-firmware/linux-firmware/{rev}/{directory}/{name}',
        ]
        ok = False
        for url in urls:
            for attempt in range(3):
                try:
                    print(f'downloading wifi fw {name} from {url} (attempt {attempt+1})', flush=True)
                    data = urllib.request.urlopen(url, timeout=180).read()
                    if len(data) != want_len or hashlib.sha256(data).hexdigest() != want_sha:
                        raise RuntimeError(f'hash/size mismatch for {name}: got {len(data)} bytes')
                    tmp = dest.with_suffix(dest.suffix + '.tmp')
                    tmp.write_bytes(data)
                    os.replace(tmp, dest)
                    ok = True
                    break
                except Exception as e:
                    print(f'WARNING download failed: {e}', flush=True)
            if ok:
                break
        if not ok:
            raise SystemExit(f'Failed to fetch verified Wi-Fi firmware {name}')
    # Remove manifest.json from firmware dir? No, build-wifi-userspace only copies listed manifest files into out/firmware


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--request', type=Path, required=True)
    request = json.loads(parser.parse_args().request.read_text())
    global SCRIPT_ROOTS
    extra_sr = Path(request.get('tree', '')) / 'scripts'
    if extra_sr.is_dir() and extra_sr not in SCRIPT_ROOTS:
        SCRIPT_ROOTS.append(extra_sr)

    tree = Path(request['tree'])
    device = Path(request.get('device') or os.environ.get('UNIXNU_DEVICE') or tree.parent / 'device')
    out = Path(request['output'])
    out.mkdir(parents=True, exist_ok=True)
    seed = Path(request['data_ramdisk'])
    seed.parent.mkdir(parents=True, exist_ok=True)
    trust = Path(request['trust_cache']) if request.get('trust_cache') else None
    pagesize = int(request.get('page_size') or os.environ.get('UNIXNU_PAGE_SIZE') or 16384)

    with tempfile.TemporaryDirectory(prefix='prepare-v4-', dir=str(out)) as td:
        work = Path(td)
        addon = work / 'addon-00-base.bin'
        addon.write_bytes(b'NGPUADD2' + struct.pack('<IIQ', 0, 0, 24))
        step = [0]

        def overlay(label, pairs):
            # filter pairs: drop a (prefix, src) pair if src does not exist
            clean = []
            for i in range(0, len(pairs), 2):
                prefix, src = pairs[i], Path(pairs[i + 1])
                if src.exists():
                    clean += [str(prefix), src]
                else:
                    print(f'overlay {label}: skip missing {src}', flush=True)
            step[0] += 1
            cand = work / f'addon-{step[0]:02d}-{label}.bin'
            if clean:
                script('addon-add-dir.py', addon, cand, *clean)
                return cand
            shutil.copyfile(addon, cand)
            return cand

        owner_daemon_dirs = []
        job_overrides = {}
        job_environment = request.get('launchd_job_environment') or {}

        # Data seed (preserve UUID / existing seed)
        if not seed.is_file():
            with os_mount(request['os_image'], work / 'seed-os') as mount:
                if not request.get('init_data'):
                    raise SystemExit('refuse to generate Data without --init-data')
                script('make-data-seed.py', mount, seed, '--gib', str(request['data_gib']),
                       '--build', request['build'], *(['--skip-setup'] if request.get('skip_setup') else []))

        # 1. Bluetooth
        bluetooth_report = None
        if request.get('bluetooth_tool'):
            bluetooth = work / 'bluetooth'
            with os_mount(request['os_image'], work / 'bt-os') as mount:
                run(sys.executable, device / request['bluetooth_tool'], bluetooth, request['bluetooth_target'], '--os-root', mount, *(['--component', request['bluetooth_component']] if request.get('bluetooth_component') else []))
            bluetooth_report = json.loads((bluetooth / 'report.json').read_text())
            dirs = []
            for prefix, relative in bluetooth_report['directories'].items():
                if (not prefix or Path(prefix).is_absolute() or '..' in Path(prefix).parts or
                        Path(relative).is_absolute() or '..' in Path(relative).parts):
                    raise ValueError('invalid Bluetooth runtime directory')
                dirs += [prefix, bluetooth / relative]
            addon = overlay('bluetooth', dirs)
            job_overrides.update(bluetooth_report.get('launchd_job_overrides') or {})
            (out / 'bluetooth-service.json').write_bytes((bluetooth / 'report.json').read_bytes())
            print('bluetooth staged OK', flush=True)

        # 2. Wi-Fi
        wifi_report = None
        if request.get('wifi_tool'):
            fetch_wifi_firmware(device)
            wifi = work / 'wifi'
            run(sys.executable, device / request['wifi_tool'], wifi, request['wifi_target'])
            wifi_report = json.loads((wifi / 'report.json').read_text())
            extra = []
            if wifi_report.get('firmware_prefix') and (wifi / 'firmware').is_dir():
                extra += [wifi_report['firmware_prefix'], wifi / 'firmware']
            else:
                fwroot = work / 'fwroot' / 'firmware' / 'ath12k/WCN7850/hw2.0'
                fwroot.mkdir(parents=True, exist_ok=True)
                for p in (device / 'firmware/wcn7850').glob('*.bin'):
                    shutil.copy2(p, fwroot / p.name)
                extra += ['firmware', fwroot.parent.parent]
            owner_daemon_dirs.append(wifi / 'daemons')
            addon = overlay('wifi', [
                request.get('wifi_bin_prefix', 'wifi-bin'), wifi / 'bin',
                'etc/wifi', wifi / 'etc/wifi',
                wifi_report.get('daemons_prefix', 'daemons'), wifi / 'daemons',
                *extra,
            ])
            (out / 'wifi-service.json').write_bytes((wifi / 'report.json').read_bytes())
            print('wifi staged OK', flush=True)

        # 3. AppleAuthStore (compat + anisetted; NO sapd)
        auth_dir = device / 'drivers/AppleAuthStore'
        if not (auth_dir / 'scripts/build-compat.py').is_file():
            raise SystemExit(f'Missing AppleAuthStore checkout: {auth_dir}')
        stage = work / 'apple-auth-store'
        compat_out = stage / 'compat'
        auth_bin_dir = stage / 'bin'
        auth_daemons = stage / 'daemons'
        auth_bin_dir.mkdir(parents=True, exist_ok=True)
        auth_daemons.mkdir(parents=True, exist_ok=True)
        env_prev_sapd = os.environ.get('UNIXNU_ENABLE_SAPD')
        os.environ['UNIXNU_ENABLE_SAPD'] = '0'
        run(sys.executable, auth_dir / 'scripts/build-compat.py', '--output', compat_out,
            '--target', 'arm64e-apple-ios27.0', '--pagesize', str(pagesize))
        unixnu_root = Path(os.environ.get('UNIXNU_ROOT') or str(tree))
        deps_cache = unixnu_root / '.cache/apple-auth-deps'
        deps_cache.mkdir(parents=True, exist_ok=True)
        run(sys.executable, auth_dir / 'scripts/build-anisetted.py', '--cache-dir', deps_cache,
            '--output', auth_bin_dir / 'unixnu-anisetted', '--target', 'arm64e-apple-ios27.0',
            '--pagesize', str(pagesize), '--sign')
        if env_prev_sapd is not None:
            os.environ['UNIXNU_ENABLE_SAPD'] = env_prev_sapd
        shutil.copy2(auth_dir / 'anisetted/org.unixnu.anisetted.plist', auth_daemons / 'org.unixnu.anisetted.plist')
        # ad-hoc sign compat dylibs consistently so cdhashes verify cleanly
        for dylib in sorted((compat_out / 'lib').glob('*')):
            if dylib.is_file():
                data = dylib.read_bytes()
                if data[:4] in (b'\xcf\xfa\xed\xfe', b'\xca\xfe\xba\xbe'):
                    run('codesign', '--force', '--sign', '-', '--pagesize', str(pagesize),
                        '--digest-algorithm', 'sha256', '--identifier', 'org.unixnu.auth.' + dylib.name, dylib)
                    verified_cdhash(dylib)
        addon = overlay('auth-lib', ['auth-lib', compat_out / 'lib'])
        owner_daemon_dirs.append(auth_daemons)
        print('AppleAuthStore staged OK', flush=True)

        # 4. Cellular agent
        cell = build_cellular_agent(device, work, pagesize, request)
        merged_auth_bin = work / 'merged-auth-bin'
        merged_auth_bin.mkdir(parents=True, exist_ok=True)
        shutil.copy2(auth_bin_dir / 'unixnu-anisetted', merged_auth_bin / 'unixnu-anisetted')
        shutil.copy2(Path(cell['bin_dir']) / 'fuxi-cellular', merged_auth_bin / 'fuxi-cellular')
        addon = overlay('auth-bin', ['auth-bin', merged_auth_bin])
        addon = overlay('bbfw', ['bbfw', cell['bbfw_dir']])
        owner_daemon_dirs.append(cell['daemons_dir'])
        print('cellular agent staged OK', flush=True)

        # 5. AppSync
        appsync_report = None
        if request.get('appsync'):
            appsync = work / 'appsync'
            with os_mount(request['os_image'], work / 'appsync-os') as mount:
                script('appsync/build.py', '--os-root', mount, '--output', appsync)
            appsync_report = json.loads((appsync / 'report.json').read_text())
            directories = [arg for prefix, directory in appsync_report['directories'].items()
                           for arg in (prefix, appsync / directory)]
            addon = overlay('appsync', directories)
            (out / 'appsync-service.json').write_bytes((appsync / 'report.json').read_bytes())
            print('appsync staged OK', flush=True)

        # 6. Unified launchd cache
        xpc_dir = work / 'xpc-out' / 'xpc'
        xpc_dir.mkdir(parents=True, exist_ok=True)
        cache_path = xpc_dir / 'launchd.plist'
        with os_mount(request['os_image'], work / 'cache-os') as mount:
            cache_report = merge_launchd_cache_v4(mount / 'System/Library/xpc/launchd.plist',
                                                  owner_daemon_dirs, cache_path, job_environment, job_overrides)
        cache_report.update(sign_launchd_cache(cache_path))
        addon = overlay('launchd-cache', ['xpc', xpc_dir])
        (out / 'wifi-launchd-cache.json').write_text(json.dumps(cache_report, indent=2) + '\n')
        print('unified launchd cache signed OK', flush=True)

        # 7. Copy final addon to out/
        final_addon = out / 'gpuaddon.bin'
        shutil.copyfile(addon, final_addon)
        addon = final_addon

        # 8. Trust cache
        sys_execs = appsync_report.get('system_executables') if appsync_report else None
        if trust is not None and trust.is_file():
            hashes = addon_hashes(addon, work / 'signed-addon', request.get('audio_system_plugins', ()), sys_execs)
            data = trust.read_bytes()
            count = struct.unpack_from('<I', data)[0]
            offsets = list(struct.unpack_from(f'<{count}I', data, 4)) + [len(data)]
            known = set()
            for index in range(count):
                module = data[offsets[index]:offsets[index + 1]]
                version, _, entries = struct.unpack_from('<I16sI', module)
                stride = {0: 20, 1: 22, 2: 24}.get(version)
                if stride is None or len(module) != 24 + entries * stride:
                    raise SystemExit('invalid original trust module')
                known.update(module[24 + i * stride:44 + i * stride].hex() for i in range(entries))
            missing = sorted(set(hashes) - known)
            print(f'trust: appended {len(missing)} new cdhashes (of {len(hashes)} addon hashes)', flush=True)
            cand = work / 'runtime-trust.bundle'
            if missing:
                script('trust-append-module.py', trust, cand, *missing)
            else:
                shutil.copyfile(trust, cand)
            trust_out = out / 'owner-trust.bundle'
            shutil.copyfile(cand, trust_out)
            trust = trust_out
        else:
            original = work / 'apple-trust.bundle'
            script('bundle-ipsw-trust.py', original, *request['trust_modules'])
            hashes = addon_hashes(addon, work / 'signed-addon', request.get('audio_system_plugins', ()), sys_execs) if addon else []
            cand = work / 'owner-trust.bundle'
            if hashes:
                script('trust-append-module.py', original, cand, *hashes)
            else:
                shutil.copyfile(original, cand)
            trust_out = out / 'owner-trust.bundle'
            shutil.copyfile(cand, trust_out)
            trust = trust_out

        (out / 'generated.json').write_text(json.dumps(dict(
            data_ramdisk=str(seed), gpu_addon=str(addon), trust_cache=str(trust)), indent=2) + '\n')
        print('generated.json written:', (out / 'generated.json').read_text(), flush=True)




def _der_wrap(tag: bytes, body: bytes) -> bytes:
    size = len(body)
    if size < 0x80:
        length = bytes([size])
    else:
        n = (size.bit_length() + 7) // 8
        length = bytes([0x80 | n]) + size.to_bytes(n, 'big')
    return tag + length + body


def _der_private_tag(name: str) -> bytes:
    num = int.from_bytes(name.encode('ascii'), 'big')
    digits = []
    while True:
        digits.insert(0, num & 0x7F)
        num >>= 7
        if not num:
            break
    return bytes([0xFF] + [d | 0x80 for d in digits[:-1]] + digits[-1:])


def _der_int(val: int) -> bytes:
    return _der_wrap(b'\x02', val.to_bytes(val.bit_length() // 8 + 1, 'big'))


def _der_named(name: str, val_der: bytes) -> bytes:
    return _der_wrap(_der_private_tag(name), _der_wrap(b'\x30', _der_wrap(b'\x16', name.encode('ascii')) + val_der))


def build_unsigned_im4m(board_id: int = 0x08, chip_id: int = 0x8150, ecid: int = 1) -> bytes:
    """Unsigned ASN.1 DER IM4M fallback matching V57AP BBUEUR25Loader identity."""
    props = b''.join(
        _der_named(k, _der_int(v))
        for k, v in (('BORD', board_id), ('CEPO', 0), ('CHIP', chip_id), ('ECID', ecid), ('SDOM', 1))
    )
    manifest = _der_named('MANB', _der_wrap(b'\x31', _der_named('MANP', _der_wrap(b'\x31', props))))
    return _der_wrap(
        b'\x30',
        _der_wrap(b'\x16', b'IM4M') + _der_int(0) + _der_wrap(b'\x31', manifest)
        + _der_wrap(b'\x04', b'') + _der_wrap(b'\x30', b''),
    )


def build_cellular_agent(device, work, pagesize, request=None):
    bb_dir = device / 'drivers/QcomSdx70Baseband'
    src = bb_dir / 'userspace/QcomCellularAgent.mm'
    if not src.is_file():
        raise SystemExit(f'Missing {src}')
    stage = work / 'cellular'
    bin_dir = stage / 'bin'
    daemons_dir = stage / 'daemons'
    bbfw_dir = stage / 'bbfw'
    bin_dir.mkdir(parents=True, exist_ok=True)
    daemons_dir.mkdir(parents=True, exist_ok=True)
    bbfw_dir.mkdir(parents=True, exist_ok=True)

    sdk = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()
    binary = bin_dir / 'fuxi-cellular'
    run(
        'xcrun', 'clang++',
        '-target', 'arm64e-apple-ios27.0',
        '-isysroot', sdk,
        '-std=c++17', '-O2', '-g0', '-fobjc-arc',
        '-Wall', '-Wextra', '-Wno-unused-parameter', '-Wno-deprecated-declarations',
        '-DQCOM_CELLULAR_AGENT_LABEL="org.unixnu.fuxi.cellular"',
        '-DQCOM_CELLULAR_AGENT_PATH="/usr/libexec/fuxi-cellular"',
        '-DQCOM_BBFW_MANIFEST_PATH="/private/var/ngpu/bbfw/manifest.hex"',
        '-DQCOM_BBFW_APTICKET_PATH="/private/var/ngpu/bbfw/apticket.der"',
        '-DQCOM_CELLULAR_LINK_IOKIT=1',
        f'-I{bb_dir / "commcenter"}',
        f'-I{bb_dir / "userspace"}',
        str(src),
        '-lz',
        '-framework', 'Foundation',
        '-framework', 'IOKit',
        '-framework', 'CoreTelephony',
        '-framework', 'SystemConfiguration',
        '-o', str(binary),
    )
    binary.chmod(0o755)
    ent = stage / 'entitlements.plist'
    ent.write_bytes(plistlib.dumps({
        'com.apple.private.security.no-container': True,
        'platform-application': True,
        'com.apple.SystemConfiguration.SCDynamicStore-write-access': True,
        'com.apple.coretelephony.Identity.get': True,
        'com.apple.CommCenter.fine-grained': ['spi'],
    }))
    run('codesign', '--force', '--sign', '-', '--pagesize', str(pagesize),
        '--digest-algorithm', 'sha256', '--identifier', 'org.unixnu.fuxi.cellular',
        '--entitlements', str(ent), str(binary))
    cdhash = verified_cdhash(binary)

    # Runtime /chosen/boot-manifest-hash is dynamically published by VerifiedRoot
    # (native_owner_publish_boot_manifest) and read directly by fuxi-cellular from
    # IODeviceTree:/chosen; stage apticket.der as offline IM4M fallback and let
    # fuxi-cellular extract the complete 27-entry OS /usr/standalone/update/Mav25.Release.bbfw
    # (staging a slim .bbfw omits qdsp6sw.mbn/bbcfg.mbn/uefi.elf required by BBUEUR25UpdateSource).
    (bbfw_dir / 'apticket.der').write_bytes(build_unsigned_im4m(board_id=0x08, chip_id=0x8150, ecid=1))
    bbfw_meta = None
    print('  cellular: using complete stock OS /usr/standalone/update/Mav25.Release.bbfw (no slim zip staged)')

    plist = {
        'Label': 'org.unixnu.fuxi.cellular',
        'ProgramArguments': ['/usr/libexec/fuxi-cellular'],
        'RunAtLoad': True,
        'KeepAlive': True,
        'ThrottleInterval': 3,
        'UserName': 'root',
        'ProcessType': 'Interactive',
    }
    (daemons_dir / 'org.unixnu.fuxi.cellular.plist').write_bytes(plistlib.dumps(plist))
    return {
        'bin_dir': bin_dir,
        'daemons_dir': daemons_dir,
        'bbfw_dir': bbfw_dir,
        'bbfw_staged': bbfw_meta,
        'manifest_source': 'IODeviceTree:/chosen/boot-manifest-hash',
        'cdhash': cdhash,
        'sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
    }

if __name__ == "__main__":
    main()
