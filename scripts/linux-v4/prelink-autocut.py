#!/usr/bin/env python3
"""Closed-loop prelink kext cutter for Linux CI.

Runs emit_prelink.py with candidate `--root` lists (reusing the cached fileset map so
each trial takes seconds), reads PRELLINK_LAYOUT / PRELLINK_CODE_TOP diagnostics and
regression policy, excludes high-address non-essential kexts via `!` roots in
device/board.toml, and stops once PRELLINK_LAYOUT_OK with comfortable headroom.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

# Tiers: never cut these unless literally nothing else remains (kept in this exact last-resort order).
PROTECTED_CORE = [
    'com.apple.filesystems.apfs',
    'com.apple.driver.AppleARMPlatform',
    'com.apple.iokit.IOStorageFamily',
    'com.apple.iokit.IODARTFamily',
    'com.apple.iokit.IOUSBDeviceFamily',
    'com.apple.iokit.IOUSBHostFamily',
    'com.apple.driver.usb.AppleUSBXHCI',
    'com.apple.driver.usb.AppleUSBXHCICommon',
    'com.apple.driver.usb.AppleUSBHub',
    'com.apple.driver.AppleUSBXDCI',
    'com.apple.driver.AppleUSBDeviceMux',
    'com.apple.driver.AppleMobileFileIntegrity',
    'com.apple.driver.AppleMobileFileIntegrityDriver',
    'com.apple.security.sandbox',
    'com.apple.security.AppleImage4',
    'com.apple.kext.CoreTrust',
    'com.apple.kec.corecrypto',
    'com.apple.kec.Libm',
    'com.apple.kext.AppleMatch',
    'com.apple.iokit.IOMobileGraphicsFamily',
    'com.apple.iokit.IOGPUFamily',
    'com.apple.iokit.IOSurface',
    'com.apple.iokit.IOGraphicsFamily',
]


def is_protected(root_id):
    clean = root_id.lstrip('!')
    for p in PROTECTED_CORE:
        if clean == p or clean.endswith('.' + p) or clean.startswith(p + '.'):
            return True
    # Also protect touch / USB mux / audio / NAND / PCIe explicitly by substring
    for kw in ('USB', 'Apfs', 'APFS', 'CoreTrust', 'MobileFileIntegrity', 'sandbox', 'AppleImage4',
               'Touch', 'Multitouch', 'HID', 'PCIe', 'NVMe', 'ANS', 'Storage', 'DART'):
        if kw in clean:
            return True
    return False


def match_root(name, candidates):
    clean_candidates = [c for c in candidates if not c.startswith('!')]
    if name in clean_candidates:
        return name
    low = name.lower()
    for c in clean_candidates:
        if c.lower() == low:
            return c
    best = None
    for c in clean_candidates:
        tail = c.rsplit('.', 1)[-1].lower()
        if tail == low or low.endswith('.' + tail) or tail in low:
            if best is None or len(c) > len(best):
                best = c
    return best


def parse_hex(text, key):
    m = re.search(rf'{re.escape(key)}=(0x[0-9a-fA-F]+|\d+)', text)
    if m:
        return int(m.group(1), 0)
    m = re.search(rf'{re.escape(key)}\s*=\s*(0x[0-9a-fA-F]+)', text)
    return int(m.group(1), 0) if m else None


def parse_code_top(text):
    rows = []
    for line in text.splitlines():
        if 'PRELLINK_CODE_TOP' not in line:
            continue
        rest = line.split('PRELLINK_CODE_TOP', 1)[1].strip()
        parts = rest.split()
        if len(parts) >= 3:
            try:
                a = int(parts[0], 0)
                b = int(parts[1], 0)
                name = parts[2]
                # Decide which of a,b is begin vs end (end >= begin)
                begin, end = (a, b) if a <= b else (b, a)
                rows.append((end, begin, name))
            except ValueError:
                continue
    rows.sort(key=lambda r: r[0], reverse=True)
    return rows


def rewrite_board_roots(board_toml, roots):
    text = Path(board_toml).read_text(encoding='utf-8')
    arr = 'roots = [\n' + ''.join(f'    {json.dumps(r)},\n' for r in roots) + ']'
    m = re.search(r'(\[kernel\.prelink\][\s\S]*?)(\broots\s*=\s*\[[^\]]*\])', text)
    if not m:
        raise SystemExit('Could not find roots array inside [kernel.prelink] in board.toml')
    new_text = text[:m.start(2)] + arr + text[m.end(2):]
    Path(board_toml).write_text(new_text, encoding='utf-8')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--unixnu', default='.')
    ap.add_argument('--device', default='../device')
    ap.add_argument('--target-headroom', type=lambda s: int(s, 0), default=0x80000)
    ap.add_argument('--max-iters', type=int, default=10)
    args = ap.parse_args()

    unixnu = Path(args.unixnu).resolve()
    device = Path(args.device).resolve()
    os.chdir(unixnu)
    sys.path.insert(0, str(unixnu / 'scripts'))

    from unixnu import cli, ipsw, kernel as kernel_mod
    from unixnu.config import Context

    parsed = cli.parser().parse_args(['build', 'prelink', 'payload', '-D', str(device)])
    ctx = Context(parsed)
    spec = ctx.board.get('kernel', {}).get('prelink') or {}
    native_kernel = Path(ctx.tree) / spec['kernel']
    summary_path = Path(device).parent / 'out' / 'prelink-cut-summary.json'
    summary_path.parent.mkdir(parents=True, exist_ok=True)

    def save_summary(obj):
        summary_path.write_text(json.dumps(obj, indent=2, default=str) + '\n')
        (Path(ctx.work) / 'prelink-cut-summary.json').write_text(json.dumps(obj, indent=2, default=str) + '\n')

    if not native_kernel.is_file():
        print(f'::error::Native XNU binary missing ({native_kernel}); kernel compilation itself failed, refusing to autocut.')
        save_summary({'status': 'kernel-missing', 'kernel': str(native_kernel)})
        return 2

    cache = ctx.option('kernelcache', 'UNIXNU_KERNELCACHE')
    if not cache:
        cache = ipsw.kernelcache(ctx, ipsw.Ipsw(ctx))
    cache = Path(cache)
    print(f'[autocut] native kernel: {native_kernel}', flush=True)
    print(f'[autocut] kernelcache: {cache}', flush=True)

    policy = None
    policy_raw = spec.get('regression_policy')
    if policy_raw:
        if policy_raw.startswith('device:'):
            p = Path(ctx.device) / policy_raw[len('device:'):]
        else:
            p = Path(ctx.tree) / policy_raw
            if not p.is_file() and (Path(ctx.device) / policy_raw).is_file():
                p = Path(ctx.device) / policy_raw
        if p.is_file():
            policy = json.loads(p.read_text())
            print(f'[autocut] loaded regression policy: {p}', flush=True)

    extra_args = list(spec.get('extra_args', []))
    if not any(a == '--page-size' or str(a).startswith('--page-size=') for a in extra_args):
        try:
            extra_args += ['--page-size', str(kernel_mod.active_page_size(ctx))]
        except Exception:
            pass

    shared_map = Path('/tmp/prelink-autocut-shared.map.json')
    cand_saved_map = Path(ctx.work) / 'kernel' / 'kernel.map.json'
    if cand_saved_map.is_file() and cand_saved_map.stat().st_size > 0:
        shutil.copyfile(cand_saved_map, shared_map)
    use_map = shared_map.is_file() and shared_map.stat().st_size > 0
    print(f'[autocut] initial shared map reuse: {use_map}', flush=True)

    current_roots = list(spec.get('roots', []))
    initial_roots = list(current_roots)
    excluded_this_session = []
    last_headroom = None

    for it in range(1, args.max_iters + 1):
        with tempfile.TemporaryDirectory(dir=str(ctx.work / 'kernel'), prefix='.autocut-') as td:
            out_macho = Path(td) / 'kernel.macho'
            cmd = [
                'python3', str(Path(ctx.tree) / spec['tool']),
                '--kernel', str(native_kernel), '--prelinked', str(cache),
                f"--slide={spec.get('slide', '0')}",
            ]
            for r in current_roots:
                cmd += ['--root', r]
            if spec.get('early_security_init'):
                cmd += ['--early-security-init', spec['early_security_init']]
            cmd += extra_args
            if use_map:
                cmd += ['--fileset-map', str(shared_map)]
            cmd += ['--output', str(out_macho)]
            log_path = Path(ctx.logs) / f'autocut-{it}.log'
            print(f'[autocut] iter {it}: running prelink with {sum(1 for r in current_roots if not r.startswith("!"))} active roots...', flush=True)
            proc = subprocess.run(cmd, cwd=str(ctx.tree), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            text = proc.stdout or ''
            log_path.write_text(text)

            # Save candidate map for reuse on later fast iterations
            cand_map = out_macho.with_suffix('.map.json')
            if cand_map.is_file() and cand_map.stat().st_size > 0:
                shutil.copyfile(cand_map, shared_map)
                if not cand_saved_map.is_file():
                    shutil.copyfile(cand_map, cand_saved_map)
                use_map = True

            ok_layout = ('PRELLINK_LAYOUT_OK' in text) and proc.returncode == 0
            headroom = parse_hex(text, 'headroom')
            last_headroom = headroom
            code_end = parse_hex(text, 'code_end')
            data_va = parse_hex(text, 'data_va')
            code_va = parse_hex(text, 'code_va')
            end_kept = parse_hex(text, 'end_kept')

            # Print brief diagnostic lines (top line + layout summary, avoid flooding)
            for line in text.splitlines():
                if any(k in line for k in ('PRELLINK_LAYOUT', 'PRELLINK_KEPT ', 'error:', 'Error:')):
                    print('  ' + line[:240], flush=True)

            policy_err = None
            if ok_layout and policy is not None:
                rec_path = out_macho.with_suffix('.json')
                if rec_path.is_file():
                    try:
                        kernel_mod.check_prelink_regressions(json.loads(rec_path.read_text()), policy)
                    except Exception as exc:
                        policy_err = str(exc)
                else:
                    policy_err = 'candidate .json record missing'

            if ok_layout and policy_err is None:
                hr = headroom if headroom is not None else 0
                if hr >= args.target_headroom or it == args.max_iters:
                    rewrite_board_roots(device / 'board.toml', current_roots)
                    print(f'[autocut] CONVERGED at iter {it}: headroom={hex(hr) if hr is not None else "unknown"} (target {hex(args.target_headroom)})', flush=True)
                    save_summary({
                        'status': 'converged', 'iterations': it, 'headroom': hr,
                        'excluded_added': excluded_this_session, 'roots': current_roots,
                    })
                    return 0
                # Positive headroom but smaller than target: do a tiny trim on top code owner to gain margin
                print(f'[autocut] layout OK but headroom {hr} < target {args.target_headroom}; trimming top module for margin', flush=True)

            elif ok_layout and policy_err is not None:
                print(f'::error::[autocut] layout OK but regression policy failed: {policy_err}', flush=True)
                save_summary({
                    'status': 'policy-failed', 'iterations': it, 'headroom': last_headroom,
                    'policy_error': policy_err, 'roots': current_roots,
                    'excluded_added': excluded_this_session, 'log': str(log_path),
                })
                return 3

            # Collision (or failure): choose next roots to exclude
            code_top = parse_code_top(text)
            candidates_now = [r for r in current_roots if not r.startswith('!')]
            ranked = []
            seen = set()

            # Desired release estimate: exceed current overflow + margin
            excess = None
            if code_end is not None and data_va is not None:
                excess = code_end - data_va
            m_exc = re.search(r'excess=(0x[0-9a-fA-F]+|\d+)', text)
            if m_exc:
                excess = int(m_exc.group(1), 0)
            target_free = max((excess or 0) + args.target_headroom + 0x40000, 0x80000)

            threshold_end = None
            if end_kept is not None:
                threshold_end = end_kept - target_free
            elif code_top:
                # Use highest kept end minus target_free
                max_end = max(r[0] for r in code_top)
                threshold_end = max_end - target_free

            # Pass 1: unprefixed, non-protected roots appearing in CODE_TOP above threshold_end (or all CODE_TOP ordered by end)
            for end, begin, name in code_top:
                r = match_root(name, candidates_now)
                if r and r not in seen and not is_protected(r):
                    if threshold_end is None or end >= threshold_end or not ranked:
                        ranked.append(r); seen.add(r)
            # Ensure we have at least the top non-protected entries even below threshold
            if len(ranked) < 3:
                for end, begin, name in code_top:
                    r = match_root(name, candidates_now)
                    if r and r not in seen and not is_protected(r):
                        ranked.append(r); seen.add(r)
            # Pass 2: protected non-core from CODE_TOP if still very short
            if not ranked:
                for end, begin, name in code_top:
                    r = match_root(name, candidates_now)
                    if r and r not in seen:
                        ranked.append(r); seen.add(r)

            if policy_err is None and ok_layout and headroom is not None and headroom < args.target_headroom:
                # Fine-tune margin: only exclude top 1 non-protected entry above code_end-margin
                ranked = ranked[:1]
            else:
                # Exclude enough top entries whose span plausibly covers target_free (bounded to 1..6 per round)
                if ranked:
                    # Prefer at most 4 at a time so we don't over-cut
                    take = min(len(ranked), 4 if target_free > 0x200000 else 2)
                    ranked = ranked[:take]

            if not ranked:
                # Fallback: non-protected unprefixed roots not already excluded
                rest = [r for r in candidates_now if not is_protected(r)]
                ranked = rest[:3]

            if not ranked:
                print('::error::[autocut] no removable candidate roots left')
                save_summary({'status': 'exhausted', 'iterations': it, 'roots': current_roots,
                              'excluded_added': excluded_this_session, 'log': str(log_path)})
                return 4

            added = []
            new_roots = []
            for r in current_roots:
                if r in ranked and not r.startswith('!'):
                    nr = '!' + r
                    added.append(nr)
                    new_roots.append(nr)
                    excluded_this_session.append(nr)
                else:
                    new_roots.append(r)
            current_roots = new_roots
            print(f'[autocut] iter {it}: excluding {len(added)} roots: {added}', flush=True)
            rewrite_board_roots(device / 'board.toml', current_roots)
            save_summary({
                'status': 'in-progress', 'iterations': it, 'last_headroom': last_headroom,
                'excluded_added': excluded_this_session, 'roots': current_roots,
            })

    print('::error::[autocut] reached max iterations without clean convergence')
    save_summary({'status': 'max-iters', 'headroom': last_headroom, 'roots': current_roots,
                  'excluded_added': excluded_this_session})
    return 5


if __name__ == '__main__':
    sys.exit(main() or 0)
