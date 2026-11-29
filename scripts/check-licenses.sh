#!/bin/sh
# Fails if a dependency or pinned kit download is missing from
# THIRD-PARTY-LICENSES.md, so every addition is registered with its licence.
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REG="$ROOT/THIRD-PARTY-LICENSES.md"
fail=0
miss() { echo "not in THIRD-PARTY-LICENSES.md: $1" >&2; fail=1; }

# Go modules (direct and indirect) from both module files
for mod in go.mod go.legacy.mod; do
  awk '/^require \(/{r=1;next} r&&/^\)/{r=0} r{print $1} /^require [^(]/{print $2}' "$ROOT/$mod"
done | sort -u | while read -r m; do
  grep -q "\`$m\`" "$REG" || { echo "not in THIRD-PARTY-LICENSES.md: Go module $m" >&2; echo x; }
done | grep -q x && fail=1

# Pinned kit components: name in the lock -> component named in the register
while read -r _ name; do
  case "$name" in
    yara-x-*) c="YARA-X" ;;
    yara-forge-*) c="YARA Forge" ;;
    sigbase-*) c="signature-base" ;;
    winpmem-*) c="WinPmem" ;;
    avml-*) c="AVML" ;;
    *) c="" ;;
  esac
  if [ -z "$c" ]; then miss "kit download $name (add a case in scripts/check-licenses.sh too)"
  elif ! grep -q "$c" "$REG"; then miss "kit component $c ($name)"; fi
done < "$ROOT/scripts/kit-sources.lock"

# Pinned versions in the kit build must match the register
for v in YARAX_VERSION YARAFORGE_TAG SIGBASE_COMMIT WINPMEM_TAG AVML_TAG; do
  val="$(sed -n "s/^$v=\"\([^\"]*\)\".*/\1/p" "$ROOT/scripts/build-kit.sh")"
  short="$(printf %s "$val" | cut -c1-7)"
  grep -q -- "$short" "$REG" || miss "$v=$val (update the version in section 2)"
done

[ $fail = 0 ] && echo "licence register: OK"
exit $fail
