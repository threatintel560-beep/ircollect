# ircollect: Project Status

**Stage: collector+mulder** · version **0.4.0-collector+mulder** · branch `collector-mulder` · tags `v0.3.0-collector-mulder`, `v0.4.0-collector-mulder`

Earlier stage (collector only) is preserved as tag `v0.2.0-docs` and in the
backup zip `~/Backups/ircollect/ircollect-v0.2.0-snapshot-2026-11-28.zip`
(not modified since).

---

## What 0.4.0 added (field upgrades)

| Feature | Status |
|---|---|
| **Clock trust**: offset vs case server, NTP (SNTP), operator-entered trusted time, device `date -u` over SSH; warning at ≥ 2 min in CLI and GUI; recorded in manifests/acquisitions; `mulder-prep` writes `clock-corrections.json`; Mulder extension reports offsets | Done; tested with a fake NTP server, real NTP, the GUI (manual time 10 min off), and a fake device clock |
| **Encrypted packages** (age): `keygen`, `encrypt_to`/`--encrypt-to`, `decrypt`, `verify --identity`, `mulder-prep --identity`; server accepts `.zip.age` | Done; end-to-end tested (fleet run → sealed upload → verify with and without the key, wrong key rejected) |
| **Per-host tokens**: HMAC tokens bound to source ID, expiry, `revoke`, `--require-host-tokens` | Done; tested (case token refused, cross-source token refused, revoked token refused, re-enrol refused) |
| **Fleet mode**: `serve --plan --expect`, `collect --fleet`, check-ins, `/dashboard`, `ircollect fleet`, `/api/last` | Done; tested locally (one host + one expected-but-missing) |
| **Incremental**: `--since last|duration|time`, `incremental` items, `{since_iso}`/`{since_epoch}`/`{start_iso}`; filtered evtx export and journal | Done; unit-tested; evtx filter not run on Windows |
| **Legacy Windows**: Go 1.20.14 build (`go.legacy.mod`, `-tags legacy`), PS2/WMI fingerprint + wmic fallback, `windows-legacy`/`ps-legacy`/`ps2` tags with alternative items, `wmic` disk listing, text menu by default | Done; full test suite passes under Go 1.20; **not run on real Windows 7/2008 R2** |
| **Raw NTFS** (`internal/ntfsraw`, go-ntfs): `ntfs` item type, `windows/ntfs_metadata`, locked files before VSS, MFT-based user-file listing | Done; tested on an NTFS image; not run on live Windows |
| **E01 writer/reader** (`internal/ewf`): segments, zlib chunks, MD5/SHA-1 inside, verify, truncation-safe; `acquire disk --format e01`, GUI selector | Done; verified with libewf `ewfverify`, `ewfinfo`, byte-identical `ewfexport` |
| **EDR allowlist** per kit (md + csv) and **code signing** (osslsigncode / codesign / notarytool) in `build-kit.sh`; `KAPE_DIR` packaging | Done; signing tested with a throwaway certificate; no real certificate yet |
| **Remote file timestamps** (`find -printf` / `stat` / `date -r`) and device clock | Done; tested on Alpine (BusyBox) and Debian containers |
| **New platforms**: Arista EOS, Aruba AOS-CX, NetScaler, MikroTik (profiles + probes); Kubernetes (kubectl); Okta (native `http` item type) | Kubernetes tested on k3s; Okta on a simulated API; network profiles **from documentation only** |
| YARA-X portability | Linux `yr` confirmed static-pie (runs offline on Alpine and CentOS 6); earlier "needs glibc" claim corrected |

---

## What changed in the collector+mulder stage (0.3.0)

| Feature | Status |
|---|---|
| **Full captures** (`ircollect acquire`, GUI step 6): native raw disk imager (MD5 + SHA-256, split parts, zero-filled bad sectors with offsets, verify-after-write, free-space check); memory via bundled WinPmem (Windows x64) and AVML (Linux x64/ARM); packet capture via pktmon / tcpdump / pktcap-uw | Done. Imager tested (incl. simulated bad sectors); disk listing tested on macOS; memory and pcap not run here (need root / Windows / Linux) |
| Acquisition records (`acquisition.json` + `.sha256`), `ircollect verify` on acquisition folders | Done; tamper detection tested |
| Kits now bundle WinPmem v4.0.rc1 and AVML v0.21.0, pinned and checksum-locked | Done |
| **Mulder adapter** (`ircollect mulder-prep`): verifies first, lays out one folder per system the way Mulder's catalog expects, restores neutralised files, hard-links large images, writes `MULDER.md`, `ircollect-index.json`, `RUN-MULDER.txt`, `litellm-local.yaml` | Done; tested on synthetic Windows evidence and on the real macOS package + a disk image |
| **Mulder extension** (`integrations/mulder/`): `ircollect_sources`, `index_ircollect_hives`, `index_ircollect_text`, `index_ircollect_findings`, `ircollect_custody`, plus `install.sh` | Done; tested in a real Mulder environment (CaseDB + Mulder `search`); Mulder's full suite still passes with it (2,472 passed; 3 radare2 live tests fail with or without it) |
| Docs: user guide sections 19 (captures) and 20 (Mulder), `integrations/mulder/README.md` | Done |

Not done in this stage: running Mulder end-to-end with a model on prepared
evidence (needs a model endpoint: Anthropic API or local GLM / DeepSeek, and
Mulder's forensic toolchain in its container).

---

## Earlier stage (v0.2.0) for reference

---

## Where the project stands

The **collection side is built**: agentless collection from hosts, network
devices and cloud tenants. It has an operator-driven GUI, an on-host
YARA/IOC scan, transfer with chain of custody, and lab-side verification.
Six field kits are built.

The **analysis side is designed but not built**: parsing, detection, LLM
triage and investigation, and the verification gate. That design is in
`docs/pipeline-walkthrough.md` and the flowchart.

The biggest gap is **real-world testing outside macOS**. Windows, ESXi,
vCenter and real network devices haven't been run yet.

---

## Features done

### Collection

| Feature | Status |
|---|---|
| One static binary per OS (Windows, Linux, macOS; x64 and ARM) | Done |
| Fingerprinting and stable **source ID** from hardware identifiers (SMBIOS UUID, serial, MachineGuid, machine-id, ESXi UUID, device serial, cloud account) | Done |
| Role detection: domain controller, IIS, Exchange, AD FS, SQL, Hyper-V, Sysmon, Docker, Kubernetes, nginx/Apache, vCenter, F5 | Done |
| 16 YAML collection profiles, embedded and overridable with `--profiles-dir` | Done |
| Windows: event logs (44 channels incl. VHDMP and SmartScreen), registry hives, execution artifacts, USN journal, persistence, accounts, firewall/port proxies, Defender, IIS, Exchange, DC/AD, AD FS, NTDS (opt-in) | Done |
| Windows: locked files through an on-demand Volume Shadow Copy, created and deleted with logging | Done (not tested on Windows) |
| Linux: process and deleted-binary hashes, logs, persistence (cron, systemd, ld.so.preload, PAM, udev), package verification, SUID, web roots, containers | Done |
| macOS: unified logs, launchd, background items, TCC, quarantine, profiles, extensions | Done; tested live |
| **User-delivered files** with download origin (Mark-of-the-Web, macOS where-from with a real bplist decoder, Linux xdg) | Done; tested live on macOS |
| **Browser history and downloads**: Chrome, Edge, Brave, Firefox, Safari | Done |
| ESXi: VIBs, acceptance level, execInstalledOnly, connections/VMCI, accounts, local.sh, logs; locally or over SSH | Done (SSH path tested with a simulated host) |
| vCenter: SSO/STS/vpxd logs, web-app integrity, vmdir DB (opt-in) | Done |
| Network devices over SSH: Cisco IOS/XE, NX-OS, ASA (incl. ArcaneDoor checks), Juniper, FortiOS, PAN-OS, F5; read-only; interactive CLI with paging and enable support; host-key recording and pinning; legacy algorithms | Done (Cisco IOS XE tested with a simulated device) |
| Cloud: AWS (per-region), Azure, GCP via their CLIs; M365/Entra via Microsoft-Extractor-Suite in one sign-in session | Done (not tested against real tenants) |
| Optional bundled tools: KAPE, winpmem, AVML, UAC, Autoruns, THOR Lite | Integration done; tools not bundled |

### Operator control (GUI)

| Feature | Status |
|---|---|
| Local web GUI built into the binary, opened in the browser; loopback only, random token, Host-header check, strict content security policy, escaped output | Done; tested |
| Six steps: case details → machine → what to collect → user files → threat scan → collect and send | Done |
| Category and **item-level** selection, size estimate without copying | Done |
| User-files review: filters, search, per-file choice, suggested files | Done |
| Threat-scan review: severity, per-rule counts, include/exclude per file | Done |
| Nothing uploaded until the operator presses Send | Done |
| Restart as administrator (UAC / macOS password dialog / pkexec) | Done (macOS path not tested end to end; Windows not tested) |
| Text menu and unattended flags for servers, ESXi, scripts | Done |

### Threat scan (in the style of THOR Lite)

| Feature | Status |
|---|---|
| YARA-X v1.23.0 engine, YARA Forge core rules (5,073), scanning an exact file list | Done; tested live |
| signature-base IOCs: 3,076 hashes, 3,849 filename patterns, 1,792 C2 | Done |
| Parallel hashing, size limit, kit and output folders excluded | Done |
| Noise control: 50 notices per rule listed, rest counted | Done |
| **C2 sweep** of all collected evidence after collection | Done |
| Possibly malicious files stored **neutralised** (`.ircq`, XOR) with both hashes; `ircollect decode` | Done; tested |

### Custody and transport

| Feature | Status |
|---|---|
| Manifest with SHA-256, original path, size and time for every artifact, plus every step's command and result | Done |
| Case server (`ircollect serve`): pinned TLS, server-side re-hash, manifest cross-check, per-case/per-source storage | Done; tested |
| **Hash-chained receipt ledger** | Done; tamper detection tested |
| `ircollect push` for late uploads, with duplicate detection | Done |
| `ircollect verify` for stores and packages | Done; tested |

### Build and documentation

| Item | Status |
|---|---|
| `scripts/build-kit.sh`: six field kits with pinned, checksum-locked third-party downloads (`scripts/kit-sources.lock`) | Done |
| `docs/USER-GUIDE.md` (in every kit) | Done |
| `docs/pipeline-walkthrough.md`: the full pipeline design | Done |
| `docs/drawbacks-of-collector-approach.md`: gaps and how they were addressed | Done |
| README | Done |
| Automated tests: 7 packages, including a simulated Cisco IOS XE, a simulated SSH appliance, the full GUI flow, scan, custody and tamper checks | All passing |

---

## Testing status

| Platform or path | Tested? |
|---|---|
| macOS collection, GUI, user files, YARA/IOC scan, package, verify, decode | **Yes**, live on a MacBook (arm64) |
| Case server, push, ledger, tamper detection | **Yes** |
| Cisco IOS XE (simulated device) | **Yes**, automated |
| SSH file collection (simulated Linux/ESXi appliance) | **Yes**, automated |
| Windows (any version, incl. legacy build) | **No.** Builds only (both toolchains); the PS2/WMI parsing is unit-tested. |
| E01 images | **Yes**, against libewf (ewfverify / ewfinfo / ewfexport) |
| Kubernetes | **Yes**, k3s in Docker |
| Okta | Simulated API only |
| Arista, Aruba CX, NetScaler, MikroTik | **No.** Commands from vendor documentation; detection unit-tested on sample output. |
| Real ESXi, vCenter | **No** |
| Real Cisco, Juniper, Fortinet, Palo Alto, F5 | **No.** Commands come from vendor documentation. |
| AWS, Azure, GCP, M365 against real tenants | **No** |
| THOR Lite flags | **No.** Best guess; check against the licensed version. |

---

## Where we left off

The last session ended after:

1. Building v0.2.0: GUI, threat scan, user files with download origin,
   browser history, neutralised storage, C2 sweep.
2. A live run on the development Mac:
   - user-files search across about 32,000 files, with real download origins
   - a YARA and IOC scan of about 200,000 files
   - collection and upload, then verify and decode
3. Fixing what the live run exposed: one huge folder exhausting the file
   budget, noisy filename rules, single-threaded hashing, the plist decoder.
4. Writing `docs/USER-GUIDE.md` and correcting two wrong claims in the README
   (filename IOC skip rate; minimum Windows version).
5. Rebuilding all six kits with the guide included.

Nothing is half-finished in the code. The working tree was clean at this
snapshot.

---

## Next steps (in suggested order, updated for collector+mulder)

0. **Run Mulder end to end** on `mulder-prep` output: build the
   `mulder-ircollect` container, run one case with the Anthropic API and one
   with local GLM 5.3 / DeepSeek V4.1 Flash, and score both on
   `~/find-evil-challenge` (its logs need a small converter into the evidence
   layout).


1. **Test on Windows.** In a Windows 10/11 and Server 2019/2022 VM: the GUI,
   UAC restart, shadow copies, Mark-of-the-Web, every Windows category, a DC
   and an IIS box.
2. **Test on real infrastructure in a lab.** ESXi 7 and 8 (local and SSH),
   vCenter, one each of Cisco IOS XE, ASA, NX-OS, Junos, FortiGate, PAN-OS.
   Fix prompt or paging quirks and any wrong commands.
3. **Test cloud collection** against a test tenant or account for each
   provider; confirm the Microsoft-Extractor-Suite cmdlet names.
4. **Lab pipeline prototype** (stage 3 onward of the design): parse a package
   into DuckDB with the normalised event schema, run Sigma/YARA/fleet-rarity
   detections, and produce a candidate queue.
5. **File-analysis lane:** decode `.ircq`, unpack ISO/ZIP/OneNote, run capa
   and oletools, optionally a sandbox.
6. **Local LLM triage and investigator** (GLM 5.3 / DeepSeek V4.1 Flash on
   vLLM/SGLang), read-only tools, and the code-based verification gate. Build
   the eval set first.
7. **Hardening and gaps** (most done in 0.4.0): still open:
   - verify the THOR Lite flags
   - run the legacy kit on real Windows 7 SP1 / 2008 R2 / 2012 R2 VMs
   - buy a code-signing certificate (OV/EV on a hardware token) and sign kits
   - a Windows 7-compatible YARA-X build (Rust `x86_64-win7-windows-msvc`, tier 3)
   - Google Workspace and Ivanti (via its Integrity Checker Tool) collection
   - test the Arista, Aruba CX, NetScaler and MikroTik profiles on real devices

---

## Open decisions

- Lab key management for sealed packages: where the identity lives, who holds
  backups, one key per case or per lab.
- Which code-signing certificate to buy (OV vs EV) and where the key lives.
- KAPE Enterprise licence: whether to buy one (raw NTFS now covers $MFT/$J).
- Which hosts the lab pipeline and local models will run on (GPU sizing).
- Default handling of sensitive categories (NTDS.dit, vCenter vmdir DB,
  memory) per engagement letter.

---

## Related artifacts (claude.ai, private to the owner's account)

- Low-footprint IR model: https://claude.ai/artifact/MmtcBVeK2c4T58MjLWA8E8
- Evidence pipeline flowchart: https://claude.ai/artifact/U2o6kATgBgsD3Ea4w8DizD

---

## Repository layout

```
main.go                      entry point
internal/cli                 commands and flags
internal/gui                 local web GUI (web/index.html embedded)
internal/collect             collection engine, packaging, neutralised storage, C2 sweep
internal/profile             profile loader; profiles/*.yaml (16 profiles)
internal/fingerprint         local machine identification
internal/remote              SSH: network CLIs and POSIX hosts
internal/cloud               AWS/Azure/GCP/M365 detection and sign-in
internal/scan                YARA-X runner, IOC matching, C2 search
internal/userfiles           user-delivered file inventory
internal/fileorigin          Mark-of-the-Web, macOS where-from, xdg origin
internal/transport           case server, client, TLS pinning, ledger, verify
internal/model               shared types, manifest schema
scripts/build-kit.sh         field kit builder (+ kit-sources.lock)
docs/                        user guide, pipeline walkthrough, drawbacks
```

Build and test: `make test`, `scripts/build-kit.sh` (Go 1.27, network access
for third-party downloads).
