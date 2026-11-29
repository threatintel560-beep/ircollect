# Requirements

`./install.sh --check` checks the build machine for you.

## Build machine (where you install from this repository)

| | Requirement | Notes |
|---|---|---|
| OS | macOS 12+, Linux (glibc or musl), or Windows 10/11 with Git for Windows | amd64 or arm64 |
| Go | 1.27.4 or newer | Downloaded into `.toolchain/` by `install.sh` if missing (official archive, SHA-256 pinned) |
| Go (legacy kits only) | 1.20.14 | Downloaded the same way by `install.sh --all-kits`; builds the Windows 7 / 2008 R2 / 8.1 / 2012 R2 kits |
| Tools | `curl`, `tar`, `unzip`, `sha256sum` or `shasum`, and `zip` (or `python3`) | Present on macOS with the Xcode command line tools and in Git Bash; `apt install curl unzip zip` on minimal Linux |
| Network | Needed once, to download Go and the pinned kit tools | Everything is cached in `.toolchain/` and `dist/.downloads/` afterwards |
| Disk | About 2 GB | Go toolchain, module cache and all eight kits |
| Rights | Normal user | Nothing is installed system-wide |

Optional:

| Tool | For |
|---|---|
| `osslsigncode` | Authenticode-signing the Windows binaries (`SIGN_PFX`) |
| Xcode `codesign`, `notarytool` | Signing and notarising the macOS kits (`APPLE_SIGN_ID`, `NOTARY_PROFILE`) |
| Your licensed KAPE | `KAPE_DIR=...` adds it to the Windows kits. See THIRD-PARTY-LICENSES.md |
| `libewf-tools` (`ewfverify`) | Independent check of E01 images in the lab |

## Field targets (where a kit runs)

Nothing is installed on a target and no internet access is needed.

| Target | Kit | Minimum | Rights |
|---|---|---|---|
| Windows 10, 11, Server 2016+ | `windows-amd64`, `windows-arm64` | – | Administrator |
| Windows 7 SP1, 8.1, Server 2008 R2, 2012, 2012 R2 | `windows-legacy-amd64`, `windows-legacy-386` | PowerShell 2.0; text menu by default | Administrator |
| Linux | `linux-amd64`, `linux-arm64` | Kernel 3.2+ (a Go requirement); static binaries, so the glibc version does not matter and no libraries are needed | root |
| macOS | `darwin-arm64`, `darwin-amd64` | macOS 12+; Full Disk Access for the terminal | admin (sudo) |
| ESXi, vCenter, network devices, appliances | any kit, run from a jump host | SSH reachable | read-only or admin account on the device |
| Microsoft 365 / Entra, AWS, Azure, GCP, Kubernetes, Okta | any kit, run from a lab workstation | read-only API credentials | – |

YARA scanning on Windows 7 / 2008 R2 may not work (YARA-X is built for
Windows 10+); hash, filename and C2 indicator scanning still do.

## Case server (`ircollect serve`)

Any machine that runs a kit, on the client network, reachable on one TCP port
(default 8443) from the hosts. Disk for the evidence: plan 1–5 GB per host for
triage, more for memory and disk images.

## Lab (Mulder integration, optional)

| | Requirement |
|---|---|
| Mulder | A Mulder checkout (Apache-2.0); Python 3.10+ |
| Install | `integrations/mulder/install.sh /path/to/mulder` |
| Tests | `pip install -r integrations/mulder/requirements-dev.txt` and run them from the Mulder checkout |
