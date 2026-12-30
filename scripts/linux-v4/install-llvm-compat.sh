#!/bin/bash
# Install Linux LLVM 18 compatibility shims used by the V4 Linux build.
# - llvm-objcopy: Mach-O --remove-section/--globalize-symbol/--redefine-sym(s)
#   routed to our pure-Python Mach-O editor (LLVM 18 rejects them for Mach-O).
# - brew --prefix llvm/lld: point at a prefix populated with LLVM 18 tools, so
#   macOS-oriented builders that resolve llvm-objcopy/llvm-objdump via brew work.
set -euo pipefail

DEVICE_DIR="${1:?device repo root required}"
SRC_HELPER="$DEVICE_DIR/scripts/linux-v4/macho_objcopy.py"
REAL_OBJCOPY="${REAL_OBJCOPY:-/usr/lib/llvm-18/bin/llvm-objcopy}"
PREFIX=/opt/llvm-local
BIN="$PREFIX/bin"

test -f "$SRC_HELPER"
test -x "$REAL_OBJCOPY"

mkdir -p "$BIN" /opt/llvm-shim /usr/local/bin
install -m 755 "$SRC_HELPER" "$BIN/macho_objcopy.py"

cat > "$BIN/llvm-objcopy" <<'EOF'
#!/bin/sh
for a in "$@"; do
  case "$a" in
    --remove-section*|--globalize-symbol*|--redefine-sym*|--redefine-syms*)
      exec python3 /opt/llvm-local/bin/macho_objcopy.py "$@"
      ;;
  esac
done
exec /usr/lib/llvm-18/bin/llvm-objcopy "$@"
EOF
chmod 755 "$BIN/llvm-objcopy"

# Expose every LLVM 18 tool through /opt/llvm-local/bin (brew --prefix llvm).
for src in /usr/lib/llvm-18/bin/*; do
  [ -e "$src" ] || continue
  name=$(basename "$src")
  if [ "$name" = "llvm-objcopy" ]; then
    continue
  fi
  ln -sf "$src" "$BIN/$name"
done
[ -x /usr/bin/clang-18 ] && ln -sf /usr/bin/clang-18 "$BIN/clang"
[ -x /usr/bin/clang++-18 ] && ln -sf /usr/bin/clang++-18 "$BIN/clang++"
[ -x /usr/lib/llvm-18/bin/ld.lld ] && ln -sf /usr/lib/llvm-18/bin/ld.lld "$BIN/ld.lld"
[ -x /usr/lib/llvm-18/bin/lld ] && ln -sf /usr/lib/llvm-18/bin/lld "$BIN/lld"

# Replace the old direct symlinks to LLVM's Mach-O-limited llvm-objcopy.
ln -sf "$BIN/llvm-objcopy" /opt/llvm-shim/llvm-objcopy
ln -sf "$BIN/llvm-objcopy" /usr/local/bin/llvm-objcopy

cat > /usr/local/bin/brew <<'EOF'
#!/bin/sh
if [ "${1:-}" = "--prefix" ]; then
  case "${2:-}" in
    llvm|lld) echo /opt/llvm-local ;;
    openssl@3) echo /usr ;;
    *) echo /opt/llvm-local ;;
  esac
  exit 0
fi
exit 1
EOF
chmod 755 /usr/local/bin/brew

echo "LLVM compat installed: $(readlink -f /usr/local/bin/llvm-objcopy), brew prefix llvm=$(/usr/local/bin/brew --prefix llvm)"
