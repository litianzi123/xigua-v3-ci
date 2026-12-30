#!/usr/bin/env python3
"""Patch UniXNU's build-fileset-release-reference.py for a Linux host.

The upstream script invokes XNU's make directly with the macOS-only subset of
arguments.  build-xnu-4k-baseline.sh exports several host make variables on
Linux (PLATFORM, HOST_CC, MIGCOM, TIGHTBEAMC, BUILD_DSYM, MEMORY_SIZE, CPU
counts and LD_KERNEL_LIBS); without them make fails immediately and the
script masks the real error behind a missing nonltolink.filelist.  Add those
arguments and print the make log tail when make fails before writing a
filelist.  Idempotent.
"""
import argparse
from pathlib import Path


MARKER = '# LINUX-HOST-ARGS (xigua-v4)'

HOST_BLOCK = '''    # LINUX-HOST-ARGS (xigua-v4): provide what build-xnu-4k-baseline.sh exports on Linux.
    if hasattr(os, 'uname') and os.uname().sysname == 'Linux':
        clt = Path(os.environ.get('CLT_PREFIX', '/opt/unixnu-linux/CommandLineTools/usr'))
        try:
            memory_size = os.sysconf('SC_PHYS_PAGES') * os.sysconf('SC_PAGE_SIZE')
        except (AttributeError, OSError, ValueError):
            memory_size = 0
        cpus = os.cpu_count() or 1
        args += [
            'PLATFORM=iPhoneOS',
            f'HOST_CC={clt / "bin/xnu-host-cc"}',
            f'MIGCOM={clt / "libexec/migcom"}',
            'TIGHTBEAMC=tightbeamc-not-supported',
            'BUILD_DSYM=0',
            f'MEMORY_SIZE={memory_size}',
            f'SYSCTL_HW_PHYSICALCPU={cpus}',
            f'SYSCTL_HW_LOGICALCPU={cpus}',
            f'LD_KERNEL_LIBS={sdk}/usr/local/lib/kernel/libcc_kext.a',
        ]
'''

DIAG_BLOCK = '''    # LINUX-HOST-ARGS (xigua-v4): surface a failing make instead of hiding it behind a missing filelist.
    filelist = output / f'{mode}-obj/RELEASE_ARM64_BCM2837' / ('nonltolink.filelist' if options.lto else 'link.filelist')
    if result.returncode and not filelist.is_file():
        print('RELEASE reference make failed without a filelist; tail of log:', flush=True)
        print('\\n'.join((output / f'{mode}-build.log').read_text(errors='replace').splitlines()[-80:]), flush=True)
        raise SystemExit(result.returncode)
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tree', required=True, type=Path)
    options = parser.parse_args()
    script = options.tree.resolve() / 'scripts/build-fileset-release-reference.py'
    if not script.is_file():
        raise SystemExit(f'fileset reference script missing: {script}')
    text = script.read_text()
    if MARKER in text:
        print(f'fileset reference already patched: {script}')
        return
    anchor = "    (output/f'{mode}-command.json').write_text(json.dumps(args,indent=2)+'\\n')\n"
    if anchor not in text:
        raise SystemExit('fileset reference command anchor not found')
    text = text.replace(anchor, HOST_BLOCK + anchor, 1)
    anchor2 = ("    print('RELEASE reference exit',result.returncode,'log',output/f'{mode}-build.log',flush=True)\n"
               "    # The bring-up patch calls native hooks")
    if anchor2 not in text:
        raise SystemExit('fileset reference failure anchor not found')
    text = text.replace(anchor2,
                        "    print('RELEASE reference exit',result.returncode,'log',output/f'{mode}-build.log',flush=True)\n"
                        + DIAG_BLOCK +
                        "    # The bring-up patch calls native hooks", 1)
    script.write_text(text)
    print(f'patched fileset reference for Linux host: {script}')


if __name__ == '__main__':
    main()
