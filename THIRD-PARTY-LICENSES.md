# Third-party licence register

Every piece of third-party code or content that ends up in the `ircollect`
binary or in a field kit is listed here with its licence and how it gets in.
`scripts/check-licenses.sh` (run by CI) fails if a Go module in `go.mod` or
`go.legacy.mod`, or a download pinned in `scripts/kit-sources.lock`, is
missing from this file. Add the row in the same change that adds the dependency.

ircollect itself is licensed under the Apache License 2.0 (`LICENSE`).

## 1. Compiled into the binary (Go modules)

| Module | Version (modern / legacy) | Licence | Used for |
|---|---|---|---|
| `filippo.io/age` | v1.3.2 / v1.2.1 | BSD-3-Clause | Sealing packages to the lab key |
| `filippo.io/hpke` | v0.4.0 / – | BSD-3-Clause | Dependency of age |
| `golang.org/x/crypto` | v0.59.0 / v0.33.0 | BSD-3-Clause | SSH client, crypto primitives |
| `golang.org/x/sys` | v0.50.0 / v0.30.0 | BSD-3-Clause | OS calls (raw disk, privileges) |
| `golang.org/x/term` | v0.48.0 / v0.29.0 | BSD-3-Clause | Password prompts |
| `gopkg.in/yaml.v3` | v3.0.1 | MIT and Apache-2.0 | Collection profiles |
| `www.velocidex.com/golang/go-ntfs` | v0.2.1 | Apache-2.0 | Reading NTFS directly ($MFT, USN, locked files) |
| `github.com/Velocidex/json` | 2022-02-24 | BSD-3-Clause | Dependency of go-ntfs |
| `github.com/Velocidex/ordereddict` | 2023-09-09 | Apache-2.0 | Dependency of go-ntfs |
| `github.com/Velocidex/yaml/v2` | v2.2.8 | Apache-2.0 | Dependency of go-ntfs |
| `github.com/davecgh/go-spew` | v1.1.2-pre | ISC | Dependency of go-ntfs |
| `github.com/kr/text` | v0.2.0 | MIT | Dependency of go-ntfs |
| Go standard library | 1.27.4 / 1.20.14 | BSD-3-Clause | Everything else |

## 2. Downloaded into field kits at build time

Pinned by SHA-256 in `scripts/kit-sources.lock`; the build refuses a download
whose hash differs. The licence text is copied into each kit's `LICENSES/`.

| Component | Pinned version | Licence | Kits | Redistribution notes |
|---|---|---|---|---|
| YARA-X (`yr`) | v1.23.0 | BSD-3-Clause | all except windows-legacy-386 | Keep the licence text with the binary. |
| YARA Forge core rule package | 20261115 | Per rule, see below | all | Each rule's `license` and `author` metadata must be kept; do not strip metadata. |
| signature-base IOC lists (hash, filename, C2) | commit 44e4129 | Detection Rule License 1.1 | all | DRL 1.1 requires keeping author attribution in derived rule sets and outputs. |
| WinPmem (`winpmem_mini_x64_rc2.exe`) | v4.0.rc1 | Apache-2.0 | windows-amd64, windows-legacy-amd64 | Signed by its authors; do not re-sign. |
| AVML (`avml`, `avml-aarch64`) | v0.21.0 | MIT | linux-amd64, linux-arm64 | – |

Licences inside the YARA Forge core package (counted 2026-11-29 from the
`license` field of each rule):

| Licence | Rules |
|---|---|
| CC BY-SA 4.0 | 1621 |
| Detection Rule License 1.1 | 383 |
| Volexity threat-intel licence | 135 |
| BSD-2-Clause | 57 |
| Apache-2.0 (BlackBerry and others, with credit) | 27 |
| CC BY 4.0 | 4 |
| MIT | 1 |

CC BY-SA 4.0 is a share-alike licence: if you modify those rules and pass the
modified rules on, they must stay under CC BY-SA 4.0. Using them to scan and
reporting matches is not affected.

## 3. Operator-supplied, never committed or bundled by default

| Component | Licence | How it gets in |
|---|---|---|
| KAPE (Kroll) | Proprietary. Free for non-commercial use only; paid or third-party (client) work needs a KAPE Enterprise licence from Kroll. | Register on Kroll's KAPE page to download it (non-commercial), or buy KAPE Enterprise for client work. Then `KAPE_DIR=/path/to/KAPE scripts/build-kit.sh` copies your licensed copy into the Windows kits with `LICENSES/KAPE-NOTICE.txt`. `.gitignore` blocks `KAPE/` and `kape.exe` from being committed. |
| THOR Lite (Nextron Systems) | Proprietary, free after registration; Nextron does not allow redistribution. | Register on the Nextron website to receive the download and a licence file (`.lic`) tied to you. Put the program and licence in `tools/thor-lite/` of a kit you use yourself. `.gitignore` blocks `thor-lite/` and `*.lic`. |
| Code-signing certificates | Yours | `SIGN_PFX`, `APPLE_SIGN_ID` at build time. Never commit them. |

## 4. Integration target (not bundled)

| Component | Licence | Relationship |
|---|---|---|
| Mulder | Apache-2.0 | `integrations/mulder/` adds tools to a Mulder checkout you already have. Nothing from Mulder is copied into this repository. |

## 5. Build-time tools (not shipped)

Go toolchain (BSD-3-Clause), the official Go archives fetched by `install.sh`
(pinned by SHA-256), and optionally `osslsigncode` (GPL-3.0, run as a separate
program, not linked).
