#!/bin/sh
# Installs the ircollect tools into a Mulder source checkout.
#   integrations/mulder/install.sh /path/to/mulder
# Then rebuild Mulder's container or reinstall the package.
set -eu
M="${1:?usage: install.sh <path to mulder checkout>}"
HERE="$(cd "$(dirname "$0")" && pwd)"
TOOLS="$M/src/mulder/server/tools"
[ -f "$TOOLS/__init__.py" ] || { echo "$TOOLS/__init__.py not found: is $M a Mulder checkout?" >&2; exit 1; }
cp "$HERE/ircollect.py" "$TOOLS/ircollect.py"
if ! grep -q "^    ircollect," "$TOOLS/__init__.py"; then
  # register the module next to the other tool imports (alphabetical slot after 'hindsight')
  python3 - "$TOOLS/__init__.py" <<'EOF'
import sys, re
p = sys.argv[1]
s = open(p).read()
s2, n = re.subn(r"(\n    hindsight,\n)", r"\1    ircollect,\n", s, count=1)
if n == 0:
    s2, n = re.subn(r"(from mulder\.server\.tools import \([^\n]*\n)", r"\1    ircollect,\n", s, count=1)
if n == 0:
    sys.exit("could not find the tool import list in " + p)
open(p, "w").write(s2)
EOF
fi
echo "Installed ircollect tools into $TOOLS"
echo "Tools added: ircollect_sources, index_ircollect_hives, index_ircollect_text, index_ircollect_findings, ircollect_custody"
echo "Rebuild: (cd $M && docker build -t mulder-ircollect .)   or   pipx install --force $M"
