#!/usr/bin/env python3
"""v4-fullstack kernel archive wrapper: runs gop legacy display (ASTON_WIFI=1), then compiles SDX70 baseband + ModemProbe."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path.cwd()
DEVICE = Path(os.environ.get('UNIXNU_DEVICE') or str(ROOT.parent / 'device'))


def run(*command, **kwargs):
    print('+', ' '.join(str(c) for c in command), flush=True)
    subprocess.run([str(c) for c in command], check=True, **kwargs)


def find_llvm_bin():
    if os.environ.get('LLVM_BIN') and Path(os.environ['LLVM_BIN']).is_dir():
        return Path(os.environ['LLVM_BIN'])
    for cand in (Path('/opt/homebrew/opt/llvm/bin'), Path('/usr/local/opt/llvm/bin')):
        if (cand / 'llvm-objcopy').is_file():
            return cand
    w = shutil.which('llvm-objcopy')
    if w:
        return Path(w).resolve().parent
    prefix = subprocess.check_output(['brew', '--prefix', 'llvm'], text=True).strip()
    return Path(prefix) / 'bin'


LLVM_BIN = find_llvm_bin()


def compile_from_record(rec, src, dst, extra=(), is_cpp=True):
    args = []
    skip_next = False
    raw = list(rec['arguments'])
    for i, a in enumerate(raw):
        if skip_next:
            skip_next = False
            continue
        if a == rec['file']:
            args.append(str(src))
        elif a == '-o':
            args += ['-o', str(dst)]
            skip_next = True
        elif a in ('-MF', '-MT', '-MQ', '-MJ'):
            skip_next = True
        elif a == '-Xclang' and i + 1 < len(raw) and raw[i + 1].startswith('-W'):
            skip_next = True
        elif a.startswith('-W'):
            continue
        else:
            args.append(a)
    args += ['-Os', '-Wno-error', '-w']
    args += list(extra)
    dst.parent.mkdir(parents=True, exist_ok=True)
    cwd = rec.get('directory') or str(ROOT)
    if not Path(cwd).is_dir():
        cwd = str(ROOT)
    run(*args, cwd=cwd)


def main():
    gop = ROOT / 'scripts/build-gop-legacy-display-27.py'
    if not gop.is_file():
        raise SystemExit(f'missing gop script in tree: {gop}')
    env = dict(os.environ, ASTON_WIFI='1')
    run(sys.executable, gop, cwd=ROOT, env=env)

    report_path = ROOT / 'build/native-legacy-display/build-report.json'
    rep = json.loads(report_path.read_text())
    archive = Path(rep.get('archive') or (ROOT / 'build/native-legacy-display/libNativeLegacyDisplay.late.a'))
    if not archive.is_file():
        candidates = sorted((ROOT / 'build').glob('**/libNativeLegacyDisplay*.a'))
        candidates = [c for c in candidates if 'late' in c.name] or candidates
        if not candidates:
            raise SystemExit('gop static library libNativeLegacyDisplay.late.a not found under build/')
        archive = candidates[-1]
    print('using archive:', archive)

    sdx70 = DEVICE / 'drivers/QcomSdx70Baseband'
    if not (sdx70 / 'include').is_dir():
        alt = ROOT / 'drivers/QcomSdx70Baseband'
        if (alt / 'include').is_dir():
            sdx70 = alt
        else:
            raise SystemExit(f'QcomSdx70Baseband checkout missing at {sdx70}')
    pkg = DEVICE / 'package'
    if not (pkg / 'FatVolume.h').is_file():
        pkg = ROOT / 'package'

    OBJ = ROOT / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837'
    cxx_rec = json.loads((OBJ / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json').read_text().strip().rstrip(','))
    c_rec = json.loads((OBJ / 'osfmk/DEVELOPMENT/startup.o.json').read_text().strip().rstrip(','))

    raw_inc = [
        sdx70 / 'include', sdx70 / 'transport', sdx70 / 'ipa', sdx70 / 'commcenter', sdx70 / 'ims',
        pkg, DEVICE / 'package', ROOT / 'package', ROOT / 'kits/ArmSmmu4K', ROOT / 'kits/sheng',
    ]
    bb_inc = ['-DCBS_CHIP_ID=0x001F30E1u', '-I', str(ROOT / '.cache/xnu-work/osfmk')]
    for d in raw_inc:
        if d.is_dir():
            bb_inc += ['-I', str(d)]

    bb_out = ROOT / 'build/qcom-sdx70-baseband'
    bb_out.mkdir(parents=True, exist_ok=True)
    objs = []

    o_mpss = bb_out / 'QcomSdx70Mpss.o'
    compile_from_record(cxx_rec, sdx70 / 'transport/QcomSdx70Mpss.cpp', o_mpss, extra=bb_inc, is_cpp=True)
    objs.append(o_mpss)

    o_cb = bb_out / 'coachz_baseband.o'
    compile_from_record(cxx_rec, sdx70 / 'commcenter/coachz_baseband.cpp', o_cb, extra=bb_inc, is_cpp=True)
    o_cb_late = bb_out / 'coachz_baseband.late.o'
    run(LLVM_BIN / 'llvm-objcopy', '--remove-section=__DATA,__mod_init_func',
        '--globalize-symbol=__GLOBAL__sub_I_coachz_baseband.cpp', o_cb, o_cb_late)
    objs.append(o_cb_late)

    o_modem = bb_out / 'ModemProbe.o'
    compile_from_record(cxx_rec, DEVICE / 'package/ModemProbe.cpp', o_modem, extra=bb_inc, is_cpp=True)
    objs.append(o_modem)

    # Stub fuxi_audio_voice_callbacks (defined in AudioProbe.cpp which is not linked in v4).
    # ModemProbe guards both the function pointer and returned pointer, so returning nullptr is safe.
    stub_cpp = bb_out / 'v4_voice_stub.cpp'
    stub_cpp.write_text('struct qcom_sdx70_voice_callbacks;\nextern "C" const struct qcom_sdx70_voice_callbacks *fuxi_audio_voice_callbacks(void) { return nullptr; }\n')
    o_stub = bb_out / 'v4_voice_stub.o'
    compile_from_record(cxx_rec, stub_cpp, o_stub, extra=bb_inc, is_cpp=True)
    objs.append(o_stub)

    for rel, oname in [
        ('transport/QcomQrtr.c', 'sdx70_QcomQrtr.o'),
        ('transport/QcomRmtfs.c', 'sdx70_QcomRmtfs.o'),
        ('transport/QcomTftp.c', 'sdx70_QcomTftp.o'),
        ('ipa/QcomIpaSmmu.c', 'sdx70_QcomIpaSmmu.o'),
    ]:
        o = bb_out / oname
        compile_from_record(c_rec, sdx70 / rel, o, extra=bb_inc + ['-DKERNEL=1'], is_cpp=False)
        objs.append(o)

    # Ensure sheng_wifi_firmware_read symbol is present in archive
    llvm_nm = LLVM_BIN / 'llvm-nm'
    nm_out = subprocess.run([str(llvm_nm), str(archive)], capture_output=True, text=True).stdout
    defined_wifi_fw = any(len(l.split()) >= 3 and l.split()[-1] == '_sheng_wifi_firmware_read' and l.split()[-2] not in ('U', 'u') for l in nm_out.splitlines())
    wf_src = DEVICE / 'package/WifiFirmware.c'
    if not defined_wifi_fw and wf_src.is_file():
        o_fw = bb_out / 'WifiFirmware.o'
        compile_from_record(json.loads((OBJ / 'bsd/DEVELOPMENT/kern_exec.o.json').read_text().strip().rstrip(',')), wf_src, o_fw, extra=bb_inc + ['-DKERNEL=1', '-mgeneral-regs-only'], is_cpp=False)
        objs.append(o_fw)

    run('xcrun', 'ar', 'rcs', archive, *objs)
    rep['archive_sha256'] = hashlib.sha256(archive.read_bytes()).hexdigest()
    report_path.write_text(json.dumps(rep, indent=2) + '\n')
    print('v4 kernel wrapper appended', len(objs), 'objects to', archive, 'new sha256', rep['archive_sha256'])


if __name__ == '__main__':
    main()
