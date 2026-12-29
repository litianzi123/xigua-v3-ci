#!/usr/bin/env python3
"""Pre-create the packed Data seed (data.dbr) on UniXNU 00f47f6 (which never runs sudo itself).

Mirrors runtime.py's own paths by building the exact UniXNU Context, mounts the OS disk image with
build-boot-runtime.py's os_mount() (make-data-seed.py on 00f47f6 requires a mount directory, NOT a .dmg
path, and requires --build), and runs make-data-seed.py under passwordless sudo. Idempotent: if the seed
already exists (e.g. restored from Actions cache) it is left untouched.
"""
import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--unixnu', default='UniXNU')
    ap.add_argument('--device', default='device')
    args = ap.parse_args()

    unixnu_dir = Path(args.unixnu).resolve()
    device_dir = Path(args.device).resolve()
    sys.path.insert(0, str(unixnu_dir / 'scripts'))

    from unixnu import cli, feeds, tree as tree_mod
    from unixnu.config import Context
    from unixnu.ipsw import Ipsw

    cli_argv = ['build', 'kernel', 'payload', '-D', str(device_dir)]
    parsed = cli.parser().parse_args(cli_argv)
    ctx = Context(parsed)

    seed = ctx.work / 'runtime' / 'data.dbr'
    seed.parent.mkdir(parents=True, exist_ok=True)
    if seed.is_file() and seed.stat().st_size > 0:
        print(f'[seed] existing seed found, preserving: {seed} ({seed.stat().st_size} bytes, sha256={sha256_file(seed)})', flush=True)
        return 0

    # Ensure ctx.tree/scripts holds the patched scripts (idempotent assembly only; no git fetch/submodule writes).
    seed_tool_rel = ctx.board['payload']['runtime']['data_seed_tool']
    if not (ctx.tree / 'scripts' / Path(seed_tool_rel).name).is_file():
        print(f'[seed] assembling UniXNU tree at {ctx.tree}', flush=True)
        modules = feeds.resolve(ctx)
        tree_mod.assemble(ctx, modules)

    spec = ctx.board['payload']['runtime']
    seed_script = ctx.tree / spec['data_seed_tool']
    runtime_script = ctx.tree / spec['tool']
    if not seed_script.is_file() or not runtime_script.is_file():
        raise SystemExit(f'[seed] missing scripts: {seed_script} / {runtime_script}')
    sys.path.insert(0, str(ctx.tree / 'scripts'))
    bbr = load_module('xigua_build_boot_runtime', runtime_script)

    print('[seed] resolving/decrypting IPSW OS disk image via Ipsw(ctx).disk_image("OS")...', flush=True)
    os_image = Ipsw(ctx).disk_image('OS')
    print(f'[seed] OS image: {os_image}', flush=True)

    python_exe = sys.executable
    env = dict(os.environ)
    # Preserve the 0002 patch switch explicitly through sudo (sudo resets the environment by default).
    mig = env.get('UNIXNU_SEED_FIRST_BOOT_MIGRATION', '1')
    sudo_prefix = ['sudo', '-n', 'env', f'UNIXNU_SEED_FIRST_BOOT_MIGRATION={mig}', f"PATH={env.get('PATH', '/usr/bin:/bin:/usr/sbin:/sbin')}"]

    work_mount = seed.parent / 'os-mount-work'
    work_mount.mkdir(parents=True, exist_ok=True)
    try:
        with bbr.os_mount(os_image, work_mount) as mount:
            cmd = sudo_prefix + [
                python_exe, str(seed_script), str(mount), str(seed),
                '--gib', str(spec['data_gib']), '--build', str(spec['build']),
            ]
            if spec.get('skip_setup'):
                cmd.append('--skip-setup')
            print('[seed] running as root: ' + ' '.join(cmd), flush=True)
            subprocess.run(cmd, cwd=str(ctx.tree), check=True)
    finally:
        shutil.rmtree(work_mount, ignore_errors=True)

    if not seed.is_file():
        raise SystemExit(f'[seed] seed was not created: {seed}')
    subprocess.run(['sudo', '-n', 'chown', f'{os.getuid()}:{os.getgid()}', str(seed)], check=True)
    os.chmod(seed, 0o644)
    print(f'[seed] OK: {seed} ({seed.stat().st_size} bytes, sha256={sha256_file(seed)})', flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
