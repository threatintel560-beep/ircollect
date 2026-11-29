#!/bin/sh
# Builds ready-to-use field kits: one folder and zip per platform with the
# collector, the YARA-X engine, YARA rules, IOC lists and their licences.
#
#   scripts/build-kit.sh            build all platforms
#   PLATFORMS="windows-amd64" scripts/build-kit.sh
#
# Optional environment:
#   GO120=~/go/bin/go1.20.14    Go 1.20 toolchain for the windows-legacy kits
#                               (Windows 7 SP1 / 8.1 / Server 2008 R2 / 2012 R2)
#   SIGN_PFX, SIGN_PFX_PASS     Authenticode certificate (.pfx) for ircollect.exe,
#   SIGN_TS                     signed with osslsigncode; timestamp URL
#   APPLE_SIGN_ID               "Developer ID Application: ..." identity for codesign
#   NOTARY_PROFILE              notarytool keychain profile: notarise the macOS kits
#   KAPE_DIR                    your licensed KAPE folder (with kape.exe): copied
#                               into the Windows kits as tools/KAPE. Never commit it.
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
VERSION="${VERSION:-0.4.1-collector+mulder}"
PLATFORMS="${PLATFORMS:-windows-amd64 windows-arm64 windows-legacy-amd64 windows-legacy-386 linux-amd64 linux-arm64 darwin-arm64 darwin-amd64}"
GO120="${GO120:-$HOME/go/bin/go1.20.14}"
SIGN_TS="${SIGN_TS:-http://timestamp.digicert.com}"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LOCK="$ROOT/scripts/kit-sources.lock"
DL="$ROOT/dist/.downloads"          # untrusted downloads live only here
KITS="$ROOT/dist/kits"
mkdir -p "$DL" "$KITS"
touch "$LOCK"

# Portable helpers: macOS has shasum, most Linux has sha256sum, Git Bash on
# Windows has sha256sum but no zip.
if command -v sha256sum >/dev/null 2>&1; then sha256() { sha256sum "$@"; }
else sha256() { shasum -a 256 "$@"; }; fi
mkzip() { # zipfile dir   (run from the dir's parent)
  if command -v zip >/dev/null 2>&1; then zip -qr "$1" "$2"
  elif command -v python3 >/dev/null 2>&1; then python3 -I -m zipfile -c "$1" "$2"
  elif command -v powershell.exe >/dev/null 2>&1; then powershell.exe -NoProfile -Command "Compress-Archive -Path '$2' -DestinationPath '$1'"
  else echo "need zip, python3 or PowerShell to create $1" >&2; exit 1; fi
}

fetch() { # url name
  url="$1"; name="$2"; out="$DL/$name"
  if [ ! -f "$out" ]; then
    echo "  downloading $name"
    curl -fsSL --retry 3 -o "$out.part" "$url"
    mv "$out.part" "$out"
  fi
  sum="$(sha256 "$out" | cut -d' ' -f1)"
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
    windows-legacy-amd64) echo "yara-x-$YARAX_VERSION-x86_64-pc-windows-msvc.zip" ;;  # built for Windows 10+; may not start on 7/2008 R2 (IOC scanning still works)
    windows-legacy-386)   echo "" ;;  # YARA-X has no 32-bit build
    linux-amd64)   echo "yara-x-$YARAX_VERSION-x86_64-unknown-linux-gnu.tar.gz" ;;
    linux-arm64)   echo "yara-x-$YARAX_VERSION-aarch64-unknown-linux-gnu.tar.gz" ;;
    darwin-arm64)  echo "yara-x-$YARAX_VERSION-aarch64-apple-darwin.tar.gz" ;;
    darwin-amd64)  echo "yara-x-$YARAX_VERSION-x86_64-apple-darwin.tar.gz" ;;
  esac
}

sign_binary() { # file os
  f="$1"
  case "$2" in
    windows)
      if [ -n "${SIGN_PFX:-}" ]; then
        command -v osslsigncode >/dev/null || { echo "SIGN_PFX set but osslsigncode is missing (brew install osslsigncode)" >&2; exit 1; }
        osslsigncode sign -pkcs12 "$SIGN_PFX" -pass "${SIGN_PFX_PASS:-}" -n "ircollect" -h sha256 -t "$SIGN_TS" -in "$f" -out "$f.signed" >/dev/null
        mv "$f.signed" "$f"; echo "   signed (Authenticode) $(basename "$f")"
      fi ;;
    darwin)
      if [ -n "${APPLE_SIGN_ID:-}" ]; then
        codesign --force --options runtime --timestamp -s "$APPLE_SIGN_ID" "$f"; echo "   signed (Developer ID) $(basename "$f")"
      fi ;;
  esac
}

signer_of() { # file -> signer text (commas removed for the CSV)
  f="$1"
  case "$f" in
    *.exe|*.dll|*.sys)
      if command -v osslsigncode >/dev/null; then
        ok=1; osslsigncode verify -in "$f" >"$DL/sig.txt" 2>&1 || ok=0
        if grep -q "No signature found" "$DL/sig.txt"; then echo "unsigned"
        else
          cn="$(grep -m1 "Subject:" "$DL/sig.txt" | sed 's/.*CN=//; s/,.*//')"
          if [ $ok = 1 ]; then echo "$cn (chain verified)"; else echo "$cn (chain not verified on the build machine)"; fi
        fi
      else echo "not checked here: run Get-AuthenticodeSignature"; fi ;;
    *)
      if [ "$(uname)" = Darwin ] && codesign -dv "$f" >/dev/null 2>&1; then
        a="$(codesign -dv --verbose=2 "$f" 2>&1 | grep -m1 '^Authority=' | cut -d= -f2 | tr ',' ';')"
        echo "${a:-ad-hoc signature}"
      else echo "unsigned"; fi ;;
  esac
}

purpose_of() {
  case "$1" in
    ircollect|ircollect.exe) echo "collector (this kit)" ;;
    */yr|*/yr.exe) echo "YARA-X scanner (VirusTotal)" ;;
    *winpmem*) echo "WinPmem memory imager (loads a kernel driver)" ;;
    *avml*) echo "AVML memory imager (Microsoft)" ;;
    *KAPE/*) echo "KAPE (Kroll; your licensed copy)" ;;
    *) echo "bundled tool" ;;
  esac
}

write_allowlist() { # kit dir, platform
  K="$1"; p="$2"
  csv="$K/EDR-ALLOWLIST.csv"
  echo "platform,file,sha256,size_bytes,signer,purpose" > "$csv"
  (cd "$K" && find . -type f \( -name '*.exe' -o -name '*.dll' -o -name '*.sys' -o -name ircollect -o -name yr -o -name 'avml*' \) | sort) | while read -r f; do
    rel="${f#./}"
    echo "$p,$rel,$(sha256 "$K/$rel" | cut -d' ' -f1),$(wc -c < "$K/$rel" | tr -d ' '),$(signer_of "$K/$rel"),$(purpose_of "$rel")" >> "$csv"
  done
  { sed "s/@PLATFORM@/$p/; s/@VERSION@/$VERSION/" "$ROOT/scripts/edr-allowlist-template.md"
    echo; echo "## Files in this kit"; echo
    echo "| File | SHA-256 | Signer | Purpose |"; echo "|---|---|---|---|"
    tail -n +2 "$csv" | while IFS=, read -r _ rel sha _ signer purpose; do echo "| \`$rel\` | \`$sha\` | $signer | $purpose |"; done
  } > "$K/EDR-ALLOWLIST.md"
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
  legacy=0
  case "$p" in
    windows-legacy-*) legacy=1; os=windows; arch="${p##*-}" ;;
    *) os="${p%-*}"; arch="${p#*-}" ;;
  esac
  ext=""; [ "$os" = windows ] && ext=".exe"
  echo "== Kit $p"
  if [ $legacy = 1 ] && [ ! -x "$GO120" ]; then
    echo "   skipped: needs the Go 1.20 toolchain at $GO120"
    echo "   install: go install golang.org/dl/go1.20.14@latest && go1.20.14 download"
    continue
  fi
  K="$KITS/ircollect-kit-$p"
  rm -rf "$K"; mkdir -p "$K/tools/yara-x" "$K/rules/yara" "$K/rules/iocs" "$K/LICENSES"

  if [ $legacy = 1 ]; then
    # Go 1.20 is the last release that targets Windows 7 / 2008 R2 / 8.1 / 2012 R2.
    (cd "$ROOT" && GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=windows GOARCH="$arch" "$GO120" build -modfile=go.legacy.mod -tags legacy -trimpath \
       -ldflags "-s -w -X ircollect/internal/model.Version=$VERSION-legacy" -o "$K/ircollect$ext" .)
  else
    (cd "$ROOT" && CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath \
       -ldflags "-s -w -X ircollect/internal/model.Version=$VERSION" -o "$K/ircollect$ext" .)
  fi
  sign_binary "$K/ircollect$ext" "$os"

  asset="$(yarax_asset "$p")"
  if [ -n "$asset" ]; then
    fetch "https://github.com/VirusTotal/yara-x/releases/download/$YARAX_VERSION/$asset" "$asset"
    X="$DL/x-$p"; rm -rf "$X"; mkdir -p "$X"
    case "$asset" in
      *.zip)    unzip -q "$DL/$asset" -d "$X" ;;
      *.tar.gz) tar -xzf "$DL/$asset" -C "$X" ;;
    esac
    cp "$(find "$X" -type f \( -name yr -o -name yr.exe \) | head -1)" "$K/tools/yara-x/yr$ext"
  else
    echo "YARA-X publishes no build for this platform: YARA scanning is unavailable; hash, filename and C2 indicator scanning still work." > "$K/tools/yara-x/NOT-AVAILABLE.txt"
  fi
  chmod +x "$K/tools/yara-x/yr$ext" "$K/ircollect$ext" 2>/dev/null || true

  # Memory acquisition tools (no Windows-on-ARM or macOS tool exists)
  case "$p" in
    windows-amd64|windows-legacy-amd64)
      fetch "https://github.com/Velocidex/WinPmem/releases/download/$WINPMEM_TAG/winpmem_mini_x64_rc2.exe" "winpmem-$WINPMEM_TAG-winpmem_mini_x64_rc2.exe"
      mkdir -p "$K/tools/winpmem"; cp "$DL/winpmem-$WINPMEM_TAG-winpmem_mini_x64_rc2.exe" "$K/tools/winpmem/winpmem_mini_x64_rc2.exe"
      cp "$DL/winpmem-$WINPMEM_TAG-LICENSE" "$K/LICENSES/winpmem-Apache-2.0.txt" ;;
    linux-amd64|linux-arm64)
      a=avml; [ "$p" = linux-arm64 ] && a=avml-aarch64
      fetch "https://github.com/microsoft/avml/releases/download/$AVML_TAG/$a" "avml-$AVML_TAG-$a"
      mkdir -p "$K/tools/avml"; cp "$DL/avml-$AVML_TAG-$a" "$K/tools/avml/$a"; chmod +x "$K/tools/avml/$a"
      cp "$DL/avml-$AVML_TAG-LICENSE" "$K/LICENSES/avml-MIT.txt" ;;
  esac

  # KAPE: only from the operator's own licensed download (see docs/USER-GUIDE.md).
  if [ "$os" = windows ] && [ -n "${KAPE_DIR:-}" ]; then
    [ -f "$KAPE_DIR/kape.exe" ] || { echo "KAPE_DIR=$KAPE_DIR has no kape.exe" >&2; exit 1; }
    mkdir -p "$K/tools/KAPE"; cp -R "$KAPE_DIR/." "$K/tools/KAPE/"
    {
      echo "KAPE is Kroll software, included from the operator's own licensed copy on $(date -u +%Y-%m-%d)."
      echo "It is not covered by this kit's other licences. Use it only within the terms of your"
      echo "Kroll licence (an Enterprise licence for paid or third-party work) and do not pass this"
      echo "kit to anyone your licence does not cover."
    } > "$K/LICENSES/KAPE-NOTICE.txt"
    echo "   added KAPE from $KAPE_DIR"
  fi

  cp "$CORE" "$K/rules/yara/yara-forge-core-$YARAFORGE_TAG.yar"
  for f in hash-iocs.txt filename-iocs.txt c2-iocs.txt; do cp "$DL/sigbase-$SIGBASE_COMMIT-$f" "$K/rules/iocs/$f"; done
  cp "$DL/sigbase-$SIGBASE_COMMIT-LICENSE" "$K/LICENSES/signature-base-DRL-1.1.txt"
  cp "$DL/yara-x-$YARAX_VERSION-LICENSE" "$K/LICENSES/yara-x-BSD-3-Clause.txt"
  cp "$DL/yara-forge-$YARAFORGE_TAG-README.md" "$K/LICENSES/yara-forge-README.md"
  cp "$ROOT/LICENSE" "$K/LICENSES/ircollect-Apache-2.0.txt"
  cp "$ROOT/NOTICE" "$K/LICENSES/NOTICE.txt"
  cp "$ROOT/THIRD-PARTY-LICENSES.md" "$K/LICENSES/THIRD-PARTY-LICENSES.md"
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
  write_allowlist "$K" "$p"
  (cd "$K" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sh -c 'if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi' _ > SHA256SUMS)
  (cd "$KITS" && rm -f "ircollect-kit-$p.zip" && mkzip "ircollect-kit-$p.zip" "ircollect-kit-$p")
  if [ "$os" = darwin ] && [ -n "${NOTARY_PROFILE:-}" ] && [ -n "${APPLE_SIGN_ID:-}" ]; then
    echo "   notarising (this can take minutes)"
    xcrun notarytool submit "$KITS/ircollect-kit-$p.zip" --keychain-profile "$NOTARY_PROFILE" --wait
  fi
  echo "   $(du -sh "$KITS/ircollect-kit-$p.zip" | cut -f1)  dist/kits/ircollect-kit-$p.zip"
done
(cd "$KITS" && sha256 ircollect-kit-*.zip > SHA256SUMS)
echo "Done. Kits and checksums are in dist/kits/"
