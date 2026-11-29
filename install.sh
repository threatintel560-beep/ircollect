#!/bin/sh
# One-step install for ircollect (collector+mulder) on macOS, Linux and
# Windows (Git Bash; install.cmd starts this for you).
#
#   ./install.sh                 build and install the kit for this machine, then open the GUI
#   ./install.sh --all-kits      also build every field kit (all OSes, incl. legacy Windows)
#   ./install.sh --check         only check the requirements
#   ./install.sh --no-test       skip the test suite
#   ./install.sh --no-launch     do not open the GUI at the end
#   ./install.sh --prefix DIR    install under DIR (default ~/.local/share/ircollect)
#
# What it does: checks requirements, uses your Go if it is new enough or
# downloads the official Go release into .toolchain/ (SHA-256 pinned below),
# runs the tests, builds the field kit with scripts/build-kit.sh (third-party
# downloads pinned in scripts/kit-sources.lock), installs the kit and an
# 'ircollect' command, and opens the GUI. It needs no administrator rights.
# Collecting evidence later does: the GUI asks for elevation when needed.
set -eu

GO_VERSION="1.27.4"
GO_LEGACY_VERSION="1.20.14"   # last Go that targets Windows 7 / 2008 R2 / 8.1 / 2012 R2
# Official archive checksums from https://go.dev/dl/?mode=json&include=all
go_sha() {
  case "$1" in
    go1.27.4.darwin-amd64.tar.gz) echo 2b799377704ef12db39bd254995d5c348c9cc8d86562ca817724390e56c38f43 ;;
    go1.27.4.darwin-arm64.tar.gz) echo 91a44a2b8a716600ad94a4f143e156116620db8828086a6e3602291be9bd0bb4 ;;
    go1.27.4.linux-amd64.tar.gz)  echo 7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840 ;;
    go1.27.4.linux-arm64.tar.gz)  echo 3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92 ;;
    go1.27.4.windows-amd64.zip)   echo 178ab98950ac69ab25069307dc6ade79f3816e414cce95b4da166a115cde1e7e ;;
    go1.27.4.windows-arm64.zip)   echo 9e7a72565792b8ab370b37ac9ac109799237abacb39ff2f541c438b963c0cc64 ;;
    go1.20.14.darwin-amd64.tar.gz) echo 754363489e2244e72cb49b4ec6ddfd6a2c60b0700f8c4876e11befb1913b11c5 ;;
    go1.20.14.darwin-arm64.tar.gz) echo 6da3f76164b215053daf730a9b8f1d673dbbaa4c61031374a6744b75cb728641 ;;
    go1.20.14.linux-amd64.tar.gz)  echo ff445e48af27f93f66bd949ae060d97991c83e11289009d311f25426258f9c44 ;;
    go1.20.14.linux-arm64.tar.gz)  echo 2096507509a98782850d1f0669786c09727053e9fe3c92b03c0d96f48700282b ;;
    go1.20.14.windows-amd64.zip)   echo 0e0d0190406ead891d94ecf00f961bb5cfa15ddd47499d2649f12eee80aee110 ;;
    go1.20.14.windows-arm64.zip)   echo 67dfb9de6c4775d3deffb3bf87c204f22b2d0ddebebc6eec5917a69e27af7370 ;;
    *) echo "" ;;
  esac
}

ALL=0; CHECK=0; TEST=1; LAUNCH=1; PREFIX=""
while [ $# -gt 0 ]; do
  case "$1" in
    --all-kits) ALL=1 ;;
    --check) CHECK=1 ;;
    --no-test) TEST=0 ;;
    --no-launch) LAUNCH=0 ;;
    --prefix) PREFIX="${2:?--prefix needs a directory}"; shift ;;
    -h|--help) sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
  esac
  shift
done

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"
say() { printf '\n==> %s\n' "$*"; }
die() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

# ---- platform -------------------------------------------------------------
case "$(uname -s)" in
  Darwin) OS=darwin ;;
  Linux) OS=linux ;;
  MINGW*|MSYS*|CYGWIN*) OS=windows ;;
  *) die "unsupported system $(uname -s): build on macOS, Linux or Windows (Git Bash)" ;;
esac
case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  arm64|aarch64) ARCH=arm64 ;;
  *) die "unsupported CPU $(uname -m): build on amd64 or arm64" ;;
esac
EXT=""; [ $OS = windows ] && EXT=".exe"
PLATFORM="$OS-$ARCH"
if [ -z "$PREFIX" ]; then
  if [ $OS = windows ]; then PREFIX="${LOCALAPPDATA:-$HOME/AppData/Local}/ircollect"
  else PREFIX="$HOME/.local/share/ircollect"; fi
fi
BINDIR="$HOME/.local/bin"

# ---- requirements ---------------------------------------------------------
say "Checking requirements on $PLATFORM"
missing=""
for t in curl tar unzip; do command -v $t >/dev/null 2>&1 || missing="$missing $t"; done
command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 || missing="$missing sha256sum"
if ! command -v zip >/dev/null 2>&1 && ! command -v python3 >/dev/null 2>&1 && ! command -v powershell.exe >/dev/null 2>&1; then
  missing="$missing zip"
fi
if [ -n "$missing" ]; then
  echo "Missing:$missing"
  case $OS in
    darwin) echo "Install the Xcode command line tools: xcode-select --install" ;;
    linux) echo "Debian/Ubuntu: sudo apt install$missing   Fedora/RHEL: sudo dnf install$missing   Alpine: apk add$missing" ;;
    windows) echo "Use Git Bash from Git for Windows (winget install Git.Git), which includes these." ;;
  esac
  exit 1
fi
echo "  curl, tar, unzip, sha256 and zip support: OK"

sha256_of() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

# version_ge A B: true if Go version A >= B (numeric, dot separated)
version_ge() {
  [ "$(printf '%s\n%s\n' "$2" "$1" | sort -t. -k1,1n -k2,2n -k3,3n | head -1)" = "$2" ]
}

# fetch_go VERSION DEST: download, verify and unpack an official Go release
fetch_go() {
  v="$1"; dest="$2"
  if [ $OS = windows ]; then a="go$v.windows-$ARCH.zip"; else a="go$v.$OS-$ARCH.tar.gz"; fi
  want="$(go_sha "$a")"
  [ -n "$want" ] || die "no pinned checksum for $a"
  mkdir -p "$ROOT/.toolchain"
  f="$ROOT/.toolchain/$a"
  if [ ! -f "$f" ]; then
    echo "  downloading $a from go.dev"
    curl -fSL --retry 3 --progress-bar -o "$f.part" "https://go.dev/dl/$a"
    mv "$f.part" "$f"
  fi
  got="$(sha256_of "$f")"
  [ "$got" = "$want" ] || { rm -f "$f"; die "checksum mismatch for $a (got $got): download removed, try again"; }
  rm -rf "$dest" "$ROOT/.toolchain/unpack"; mkdir -p "$ROOT/.toolchain/unpack"
  case "$a" in
    *.zip) unzip -q "$f" -d "$ROOT/.toolchain/unpack" ;;
    *) tar -xzf "$f" -C "$ROOT/.toolchain/unpack" ;;
  esac
  mv "$ROOT/.toolchain/unpack/go" "$dest"; rm -rf "$ROOT/.toolchain/unpack"
  echo "  Go $v verified and unpacked in ${dest#$ROOT/}"
}

GO=""
if command -v go >/dev/null 2>&1; then
  have="$(go env GOVERSION 2>/dev/null | sed 's/^go//; s/[^0-9.].*//')"
  if [ -n "$have" ] && version_ge "$have" "$GO_VERSION"; then GO="$(command -v go)"; echo "  Go $have: OK ($GO)"; fi
fi
if [ -z "$GO" ] && [ -x "$ROOT/.toolchain/go/bin/go$EXT" ]; then
  GO="$ROOT/.toolchain/go/bin/go$EXT"; echo "  Go: using .toolchain/go"
fi
if [ -z "$GO" ]; then
  if [ $CHECK = 1 ]; then echo "  Go $GO_VERSION or newer: not found (the installer will download it into .toolchain/)"
  else fetch_go "$GO_VERSION" "$ROOT/.toolchain/go"; GO="$ROOT/.toolchain/go/bin/go$EXT"; fi
fi
if [ $ALL = 1 ]; then
  if [ -x "$HOME/go/bin/go$GO_LEGACY_VERSION$EXT" ] && [ -d "$HOME/sdk/go$GO_LEGACY_VERSION" ]; then
    GO120="$HOME/go/bin/go$GO_LEGACY_VERSION$EXT"
  elif [ -x "$ROOT/.toolchain/go$GO_LEGACY_VERSION/bin/go$EXT" ]; then
    GO120="$ROOT/.toolchain/go$GO_LEGACY_VERSION/bin/go$EXT"
  elif [ $CHECK = 1 ]; then GO120=""; echo "  Go $GO_LEGACY_VERSION (legacy Windows kits): will be downloaded"
  else fetch_go "$GO_LEGACY_VERSION" "$ROOT/.toolchain/go$GO_LEGACY_VERSION"; GO120="$ROOT/.toolchain/go$GO_LEGACY_VERSION/bin/go$EXT"; fi
fi
if [ $CHECK = 1 ]; then echo; echo "Requirements check done. See REQUIREMENTS.md for the field targets."; exit 0; fi

# Use exactly this toolchain; do not let go.mod switch it silently.
export GOTOOLCHAIN=local
PATH="$(dirname "$GO"):$PATH"; export PATH

# ---- test -----------------------------------------------------------------
if [ $TEST = 1 ]; then
  say "Running the test suite (skip with --no-test)"
  go vet ./... && go test ./... || die "tests failed: nothing was installed"
fi

# ---- build kits -----------------------------------------------------------
say "Building the field kit (third-party tools are checked against scripts/kit-sources.lock)"
if [ $ALL = 1 ]; then
  GO120="${GO120:-}" sh "$ROOT/scripts/build-kit.sh"
else
  PLATFORMS="$PLATFORM" sh "$ROOT/scripts/build-kit.sh"
fi
KIT="$ROOT/dist/kits/ircollect-kit-$PLATFORM"
[ -x "$KIT/ircollect$EXT" ] || die "the kit for $PLATFORM was not built"

# ---- install --------------------------------------------------------------
say "Installing into $PREFIX"
DEST="$PREFIX/kit-$PLATFORM"
mkdir -p "$PREFIX"
rm -rf "$DEST.new"; cp -R "$KIT" "$DEST.new"
rm -rf "$DEST"; mv "$DEST.new" "$DEST"
if [ $OS = windows ]; then
  printf '@echo off\r\n"%s\\ircollect.exe" %%*\r\n' "$(cygpath -w "$DEST" 2>/dev/null || echo "$DEST")" > "$PREFIX/ircollect.cmd"
  echo "  command: $PREFIX/ircollect.cmd (add $PREFIX to PATH to type 'ircollect' anywhere)"
else
  mkdir -p "$BINDIR"
  printf '#!/bin/sh\nexec "%s/ircollect" "$@"\n' "$DEST" > "$BINDIR/ircollect"
  chmod +x "$BINDIR/ircollect"
  echo "  command: $BINDIR/ircollect"
  case ":$PATH:" in
    *":$BINDIR:"*) ;;
    *) case "$(basename "${SHELL:-sh}")" in zsh) rc=.zshrc ;; bash) rc=.bashrc ;; *) rc=.profile ;; esac
       echo "  $BINDIR is not on your PATH. Add it:  echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/$rc" ;;
  esac
fi
"$DEST/ircollect$EXT" version 2>/dev/null || true

cat <<EOF

Installed.
  Kit for this machine : $DEST
  Kit zips for the field: $ROOT/dist/kits/   (copy a zip to USB; nothing to install on targets)
  Lab key (do this once): ircollect keygen    then put the public key in ircollect.json "encrypt_to"
  Guide                : $ROOT/docs/USER-GUIDE.md
EOF

# ---- play -----------------------------------------------------------------
if [ $LAUNCH = 1 ]; then
  if [ $OS = linux ] && [ -z "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
    echo; echo "No desktop session: start the text menu with  sudo $DEST/ircollect"
  else
    say "Opening the GUI (Ctrl+C here to stop it)"
    cd "$DEST" && exec "./ircollect$EXT" gui
  fi
fi
