#!/bin/sh
# Builds ready-to-use field kits: one folder and zip per platform with the
# collector, the YARA-X engine, YARA rules, IOC lists and their licences.
#
#   scripts/build-kit.sh            build all platforms
#   PLATFORMS="windows-amd64" scripts/build-kit.sh
#
# Third-party downloads are pinned and checked against scripts/kit-sources.lock.
# On the first run the lock file is created: review it and commit it. Later
# runs refuse any download whose SHA-256 differs from the lock.
set -eu

YARAX_VERSION="v1.23.0"                                    # released 2026-11-05
YARAFORGE_TAG="20261115"                                   # rule package, 2026-11-15
SIGBASE_COMMIT="44e41291758060ee99db6ab9022d8e93f55f5125"  # signature-base, 2026-11-13
WINPMEM_TAG="v4.0.rc1"                                     # WinPmem, signed winpmem_mini_x64_rc2.exe
AVML_TAG="v0.21.0"                                         # AVML, released 2026-10-09
VERSION="${VERSION:-0.3.0-collector+mulder}"
PLATFORMS="${PLATFORMS:-windows-amd64 windows-arm64 linux-amd64 linux-arm64 darwin-arm64 darwin-amd64}"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LOCK="$ROOT/scripts/kit-sources.lock"
DL="$ROOT/dist/.downloads"          # untrusted downloads live only here
KITS="$ROOT/dist/kits"
mkdir -p "$DL" "$KITS"
touch "$LOCK"

fetch() { # url name
  url="$1"; name="$2"; out="$DL/$name"
  if [ ! -f "$out" ]; then
    echo "  downloading $name"
    curl -fsSL --retry 3 -o "$out.part" "$url"
    mv "$out.part" "$out"
  fi
  sum="$(shasum -a 256 "$out" | cut -d' ' -f1)"
  locked="$(grep " $name\$" "$LOCK" | cut -d' ' -f1 || true)"
  if [ -z "$locked" ]; then
    echo "$sum $name" >> "$LOCK"
    echo "  locked   $name $sum (new: review scripts/kit-sources.lock)"
  elif [ "$locked" != "$sum" ]; then
    echo "SHA-256 MISMATCH for $name: lock has $locked, download is $sum" >&2
    exit 1
  fi
}

yarax_asset() { # platform -> asset name
  case "$1" in
    windows-amd64) echo "yara-x-$YARAX_VERSION-x86_64-pc-windows-msvc.zip" ;;
    windows-arm64) echo "yara-x-$YARAX_VERSION-x86_64-pc-windows-msvc.zip" ;;  # no native ARM build in this release; runs under Windows x64 emulation
    linux-amd64)   echo "yara-x-$YARAX_VERSION-x86_64-unknown-linux-gnu.tar.gz" ;;
    linux-arm64)   echo "yara-x-$YARAX_VERSION-aarch64-unknown-linux-gnu.tar.gz" ;;
    darwin-arm64)  echo "yara-x-$YARAX_VERSION-aarch64-apple-darwin.tar.gz" ;;
    darwin-amd64)  echo "yara-x-$YARAX_VERSION-x86_64-apple-darwin.tar.gz" ;;
  esac
}

echo "== Fetching rules and indicators"
fetch "https://github.com/YARAHQ/yara-forge/releases/download/$YARAFORGE_TAG/yara-forge-rules-core.zip" "yara-forge-rules-core-$YARAFORGE_TAG.zip"
for f in hash-iocs.txt filename-iocs.txt c2-iocs.txt LICENSE; do
  fetch "https://raw.githubusercontent.com/Neo23x0/signature-base/$SIGBASE_COMMIT/$( [ $f = LICENSE ] && echo LICENSE || echo iocs/$f )" "sigbase-$SIGBASE_COMMIT-$f"
done
fetch "https://raw.githubusercontent.com/VirusTotal/yara-x/$YARAX_VERSION/LICENSE" "yara-x-$YARAX_VERSION-LICENSE"
fetch "https://raw.githubusercontent.com/Velocidex/WinPmem/$WINPMEM_TAG/LICENSE" "winpmem-$WINPMEM_TAG-LICENSE"
fetch "https://raw.githubusercontent.com/microsoft/avml/$AVML_TAG/LICENSE" "avml-$AVML_TAG-LICENSE"
fetch "https://raw.githubusercontent.com/YARAHQ/yara-forge/$YARAFORGE_TAG/README.md" "yara-forge-$YARAFORGE_TAG-README.md"

RULES_TMP="$DL/rules-$YARAFORGE_TAG"
rm -rf "$RULES_TMP"; mkdir -p "$RULES_TMP"
unzip -q "$DL/yara-forge-rules-core-$YARAFORGE_TAG.zip" -d "$RULES_TMP"
CORE="$(find "$RULES_TMP" -name '*.yar' | head -1)"

for p in $PLATFORMS; do
  os="${p%-*}"; arch="${p#*-}"; ext=""; [ "$os" = windows ] && ext=".exe"
  echo "== Kit $p"
  K="$KITS/ircollect-kit-$p"
  rm -rf "$K"; mkdir -p "$K/tools/yara-x" "$K/rules/yara" "$K/rules/iocs" "$K/LICENSES"

  (cd "$ROOT" && CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath \
     -ldflags "-s -w -X ircollect/internal/model.Version=$VERSION" -o "$K/ircollect$ext" .)

  asset="$(yarax_asset "$p")"
  fetch "https://github.com/VirusTotal/yara-x/releases/download/$YARAX_VERSION/$asset" "$asset"
  X="$DL/x-$p"; rm -rf "$X"; mkdir -p "$X"
  case "$asset" in
    *.zip)    unzip -q "$DL/$asset" -d "$X" ;;
    *.tar.gz) tar -xzf "$DL/$asset" -C "$X" ;;
  esac
  cp "$(find "$X" -type f \( -name yr -o -name yr.exe \) | head -1)" "$K/tools/yara-x/yr$ext"
  chmod +x "$K/tools/yara-x/yr$ext" "$K/ircollect$ext" 2>/dev/null || true

  # Memory acquisition tools (no Windows-on-ARM or macOS tool exists)
  case "$p" in
    windows-amd64)
      fetch "https://github.com/Velocidex/WinPmem/releases/download/$WINPMEM_TAG/winpmem_mini_x64_rc2.exe" "winpmem-$WINPMEM_TAG-winpmem_mini_x64_rc2.exe"
      mkdir -p "$K/tools/winpmem"; cp "$DL/winpmem-$WINPMEM_TAG-winpmem_mini_x64_rc2.exe" "$K/tools/winpmem/winpmem_mini_x64_rc2.exe"
      cp "$DL/winpmem-$WINPMEM_TAG-LICENSE" "$K/LICENSES/winpmem-Apache-2.0.txt" ;;
    linux-amd64|linux-arm64)
      a=avml; [ "$p" = linux-arm64 ] && a=avml-aarch64
      fetch "https://github.com/microsoft/avml/releases/download/$AVML_TAG/$a" "avml-$AVML_TAG-$a"
      mkdir -p "$K/tools/avml"; cp "$DL/avml-$AVML_TAG-$a" "$K/tools/avml/$a"; chmod +x "$K/tools/avml/$a"
      cp "$DL/avml-$AVML_TAG-LICENSE" "$K/LICENSES/avml-MIT.txt" ;;
  esac

  cp "$CORE" "$K/rules/yara/yara-forge-core-$YARAFORGE_TAG.yar"
  for f in hash-iocs.txt filename-iocs.txt c2-iocs.txt; do cp "$DL/sigbase-$SIGBASE_COMMIT-$f" "$K/rules/iocs/$f"; done
  cp "$DL/sigbase-$SIGBASE_COMMIT-LICENSE" "$K/LICENSES/signature-base-DRL-1.1.txt"
  cp "$DL/yara-x-$YARAX_VERSION-LICENSE" "$K/LICENSES/yara-x-BSD-3-Clause.txt"
  cp "$DL/yara-forge-$YARAFORGE_TAG-README.md" "$K/LICENSES/yara-forge-README.md"
  cp "$ROOT/ircollect.json.example" "$K/ircollect.json.example"
  cp "$ROOT/scripts/kit-README.txt" "$K/README.txt"
  cp "$ROOT/scripts/tools-README.txt" "$K/tools/README.txt"
  cp "$ROOT/docs/USER-GUIDE.md" "$K/USER-GUIDE.md"
  mkdir -p "$K/lab/mulder-extension"; for f in README.md install.sh ircollect.py test_ircollect.py; do cp "$ROOT/integrations/mulder/$f" "$K/lab/mulder-extension/"; done
  cat > "$K/rules/SOURCES.txt" <<EOF
YARA rules: YARA Forge core package $YARAFORGE_TAG (https://github.com/YARAHQ/yara-forge).
  Each rule keeps the licence of its source repository; see the rule metadata.
IOC lists: Florian Roth / Nextron signature-base, commit $SIGBASE_COMMIT
  (https://github.com/Neo23x0/signature-base), Detection Rule License 1.1.
YARA engine: VirusTotal YARA-X $YARAX_VERSION (BSD-3-Clause).
Add your own rules as .yar files in rules/yara and your own indicators in rules/iocs
(hash-*.txt, filename-*.txt, c2-*.txt, same formats).
EOF
  (cd "$K" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 shasum -a 256 > SHA256SUMS)
  (cd "$KITS" && rm -f "ircollect-kit-$p.zip" && zip -qr "ircollect-kit-$p.zip" "ircollect-kit-$p")
  echo "   $(du -sh "$KITS/ircollect-kit-$p.zip" | cut -f1)  dist/kits/ircollect-kit-$p.zip"
done
(cd "$KITS" && shasum -a 256 ircollect-kit-*.zip > SHA256SUMS)
echo "Done. Kits and checksums are in dist/kits/"
