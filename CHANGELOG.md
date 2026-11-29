# Changelog

Versions are labelled `collector+mulder` from 0.3.0 on.

## 0.4.1-collector+mulder (2026-11-29)

Repository and packaging release; no collection changes.

- One-step install: `install.sh` (macOS, Linux, Git Bash), `Install.command`
  (macOS double-click), `install.cmd` / `install.ps1` (Windows double-click).
  Downloads a pinned Go release when needed, tests, builds and installs the
  kit, opens the GUI.
- Apache-2.0 licence, NOTICE, and a third-party licence register checked by
  `scripts/check-licenses.sh`. Each kit now carries the project licence,
  NOTICE and the register in `LICENSES/`.
- REQUIREMENTS.md, SECURITY.md, CONTRIBUTING.md.
- GitHub Actions: tests on Linux, macOS and Windows; the Go 1.20 legacy build;
  licence, gofmt and shell checks; an install test; tag-driven draft releases
  with every kit attached.
- Kit build works with `sha256sum` and without `zip` (Linux, Git Bash).

## 0.4.0-collector+mulder (2026-11-29)

Field upgrades: clock trust, sealed (age) packages, per-host upload tokens,
fleet mode with plan and dashboard, incremental collection, legacy Windows
kits (Go 1.20), raw NTFS reading, E01 images, EDR allowlists and code signing,
Arista / Aruba CX / NetScaler / MikroTik / Kubernetes / Okta profiles, remote
file timestamps. See README "What 0.4 added" and user guide chapter 21.

## 0.3.0-collector+mulder (2026-11-28)

Full captures (disk images, memory dumps with WinPmem / AVML, packet
captures), `mulder-prep`, and the Mulder integration tools.

## 0.2.0 (2026-11-28)

Agentless collector with GUI, source fingerprinting, profiles for Windows,
Linux, macOS, ESXi, vCenter, network devices and cloud, YARA-X and IOC
scanning, case server with pinned TLS and a custody ledger.
