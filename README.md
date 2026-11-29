# ircollect

Agentless incident response collector. One binary per OS, nothing installed.
It identifies the source, offers the collections that fit it, packages the
evidence with a manifest that ties every file to the source, and uploads it to
a case server on the client network. The case server's store then goes to the
lab, where `ircollect verify` proves nothing changed on the way.

```
 client network                                              your lab
 ┌───────────────────────────────────────────────┐
 │ Windows / Linux / macOS / ESXi / vCenter      │
 │   ircollect (from USB or share) ──┐           │
 │ Routers, firewalls, VPNs          │  HTTPS     │
 │   ircollect remote (over SSH) ────┼──────────▶ ircollect serve ──▶ encrypted drive ──▶ ircollect verify
 │ M365 / AWS / Azure / GCP          │  pinned    │  (case server:     or secure copy
 │   ircollect cloud (from lab box) ─┘  cert      │   store + ledger)
 └───────────────────────────────────────────────┘
```

## Install (one step)

```
git clone <this repository> ircollect && cd ircollect
./install.sh                 # macOS / Linux
```

On a Mac you can double-click `Install.command`; on Windows double-click
`install.cmd` (needs Git for Windows). The installer checks the requirements,
downloads Go if needed (official release, SHA-256 pinned), runs the tests,
builds the field kit for this machine with its pinned tools and rules, installs
an `ircollect` command, and opens the GUI. `./install.sh --all-kits` builds the
kits for every platform into `dist/kits/` for USB. Tagged releases also publish
the kits on the GitHub Releases page.

See [REQUIREMENTS.md](REQUIREMENTS.md) for build and target requirements,
[THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md) for every bundled component
and its licence, and [docs/USER-GUIDE.md](docs/USER-GUIDE.md) for operation.
Licensed under [Apache-2.0](LICENSE).

## The operator decides what is collected

`ircollect` started on a desktop (or `ircollect gui`) opens a point-and-click
interface in the local browser. It is served by the collector itself on
`127.0.0.1` with a random per-run token; nothing is installed and nothing
listens on the network. It runs in six steps:

1. **Case details:** case ID, operator, case server address, token and pin, with a connection test.
2. **This machine:** how it was identified, plus "Restart as administrator"
   (the UAC prompt on Windows, a password dialog on macOS, pkexec on Linux).
3. **What to collect:** tick categories, open them to switch individual
   items off, and "Estimate size" lists what would be copied without copying.
4. **User files:** Downloads, Desktop, mail and Teams attachments and Temp,
   listed with where each file was downloaded from (Windows Mark-of-the-Web,
   macOS quarantine and where-from attributes, Linux xdg attributes). Risky,
   recent files are suggested; only the ones you tick are copied.
5. **Threat scan:** a sweep in the style of THOR Lite, using YARA-X with the
   YARA Forge rules plus signature-base hash, filename and C2 indicators.
   Matches are listed by severity and you pick which to include.
6. **Collect and send:** builds the package and shows its hash, failures and
   findings. Nothing is uploaded until you press "Send to case server".

Possibly malicious files (chosen user files, scan hits) are stored
**neutralised** (XOR-encoded, `.ircq`), so antivirus on the collector, the
case server or the lab does not quarantine the package. The manifest keeps
both hashes. Restore them in an isolated lab with
`ircollect decode file.ircq out`.

After collection, every artifact is checked against the kit's C2 indicators:
connection tables, DNS caches, browser history and logs. Hits go into
`artifacts/_scan/c2-hits.jsonl`.

The text menu (`ircollect collect`) and flags stay available for headless
servers, ESXi, SSH sessions and scripted collection.

## Full captures and Mulder (collector+mulder)

- `ircollect acquire list|disk|memory|pcap` (and GUI step 6) takes raw disk
  images, memory dumps (bundled WinPmem / AVML) and packet captures (built-in
  pktmon / tcpdump / pktcap-uw), each in its own folder with `acquisition.json`.
- `ircollect mulder-prep --out DIR <store|zip|acquisition>...` builds a
  verified evidence folder for [Mulder](https://github.com/calebevans/mulder).
  `integrations/mulder/` adds Mulder tools for triage evidence (loose hives,
  text output, scan findings, custody checks). See
  `integrations/mulder/README.md` and user guide sections 19–20.

## How evidence is tied to a machine

* **Source ID.** Each source gets an ID derived from hardware and OS
  identifiers: SMBIOS UUID, serial number, Windows MachineGuid,
  `/etc/machine-id`, ESXi system UUID, or a router's chassis serial. The same
  machine gets the same ID on every run, even if its IP address or hostname
  changes. Cloud sources use the account, subscription, project or tenant
  (`aws-123456789012`, `m365-contoso.onmicrosoft.com`).
* **Package name.** `<case>_<hostname>_<source-id>_<UTC time>.zip`
* **Inside the package.** `fingerprint.json` (everything known about the
  source), `collection.log`, and `manifest.json`. The manifest lists every
  artifact with its `source_id`, SHA-256, original path, original size and
  modified time, and whether it came from a shadow copy.
* **On the server.** Files are stored under `<case>/<source-id>_<hostname>/`.
  The server re-hashes every upload and rejects any mismatch. It checks that
  the manifest's source ID and case match the upload, and records each
  receipt in `ledger.jsonl`. Every ledger entry contains the hash of the one
  before it, so editing or deleting an entry breaks the chain.

## Building field kits

```
./install.sh --all-kits --no-launch   # all eight kits into dist/kits/ (fetches Go 1.20 for the legacy ones)
scripts/build-kit.sh                  # the same, with your own Go toolchains
```

Each kit contains the collector, YARA-X, the YARA Forge core rules, the
signature-base IOC lists, their licences and a SHA256SUMS file. The versions
are pinned in the script:

| Component | Version |
|---|---|
| YARA-X | v1.23.0 |
| YARA Forge | 20261115 |
| signature-base | commit 44e4129 |

Every download is checked against `scripts/kit-sources.lock`, and a changed
file stops the build. THOR Lite is supported but not bundled: Nextron requires
registration and doesn't allow redistribution. Put your licensed copy in
`tools/thor-lite/`. KAPE is handled the same way (`KAPE_DIR=...`). See
THIRD-PARTY-LICENSES.md, section 3, for how to obtain both.

## Field kit layout

```
USB:\
  ircollect-windows-amd64.exe   (and/or linux, macOS builds)
  ircollect.json                case settings (see ircollect.json.example)
  tools\                        optional third-party collectors
    KAPE\kape.exe               raw NTFS triage ($MFT, $J, locked files)
    winpmem_mini_x64.exe        Windows memory
    avml                        Linux memory
    uac\uac                     Unix-like Artifacts Collector
    autorunsc64.exe             Sysinternals Autoruns
```

The collector works without anything in `tools`. Items that need a missing
tool are skipped and logged. Output is written next to the binary
(`ircollect-output`) unless you pass `--out`.

## Running it

### 1. Case server (one per engagement, on a host you control in the client network)

```
ircollect serve --listen :8443 --store D:\case-ACME --token <long random token> --hosts 10.0.5.20
```

It prints a certificate **pin**. Put the server URL, token and pin into
`ircollect.json` on the field kit.

### 2. Hosts (run as Administrator or root)

```
ircollect                          interactive: fingerprint, menu, collect, upload
ircollect --defaults --yes         unattended, default categories (good for GPO/SCCM/SSH loops)
ircollect --only windows/eventlogs,windows/registry
ircollect fingerprint              show identity and available categories only
```

Notes for each platform:
* **Windows.** Locked files (user hives, Amcache, SRUM, event logs) are read
  through a volume shadow copy. The copy is created on demand and deleted at
  the end; both steps are logged. Pass `--no-shadow` to forbid this. Use the
  KAPE category for $MFT and $J.
* **ESXi.** Write output to a datastore:
  `--out /vmfs/volumes/datastore1/ircollect`. If `execInstalledOnly` blocks
  the binary, use remote mode.
* **vCenter.** Copy the Linux build to the appliance and run it from bash.
  You get both the Linux and vCenter profiles.

### 3. Network devices and appliances (from a jump host)

```
ircollect remote --host 10.0.0.1 --user ir-ro                 # password prompt
ircollect remote --host 10.0.0.2 --user admin --enable        # Cisco ASA / IOS enable
ircollect remote --host esx01 --user root --key id_ed25519    # ESXi or Linux appliance over SSH
```

The tool detects Cisco IOS/IOS XE, NX-OS, ASA, Juniper Junos, FortiOS, PAN-OS,
ESXi, vCenter, F5 BIG-IP and generic Linux. Only read-only commands run, plus
session-only settings such as `terminal length 0`; the configuration is never
changed. The device's SSH host key is recorded in the package. Use
`--host-key SHA256:...` to refuse an unexpected key. Legacy SSH algorithms are
accepted, because old network gear often needs them.

### 4. Cloud (from a lab workstation with read-only access)

```
ircollect cloud --provider aws [--aws-profile client-ro]
ircollect cloud --provider azure
ircollect cloud --provider gcp
ircollect cloud --provider m365 --tenant contoso.onmicrosoft.com                   # device-code sign-in
ircollect cloud --provider m365 --tenant contoso.onmicrosoft.com --app-id <id> --cert-thumbprint <thumb>
```

Each provider needs its own CLI: aws, az, gcloud, or PowerShell 7 with
`Microsoft-Extractor-Suite` for M365. `--days` sets the time window
(default 90).

### 5. In the lab

```
ircollect verify D:\case-ACME          checks the ledger chain, every package hash and every artifact hash
ircollect verify package.zip           checks one package
```

### Uploads that failed

Packages stay in the output folder. Send them later:

```
ircollect push ircollect-output\*.zip
```

## What gets collected

Run `ircollect profiles --all` for the full list. Profiles are YAML files in
`internal/profile/profiles/`, compiled into the binary. To add or override a
profile in the field without rebuilding, put a YAML file in a folder and pass
`--profiles-dir`. A file with the same `id` replaces the built-in profile.

| Source | Default categories |
|---|---|
| Windows | system, running state, key event logs, registry hives, execution artifacts (Prefetch, SRUM, Amcache, USN journal), persistence, accounts, firewall/port proxies, Defender, executables in writable paths; plus IIS, Exchange, domain controller and AD FS when detected |
| Linux | system, running state with process hashes and deleted binaries, /var/log, histories and SSH, persistence (cron, systemd, ld.so.preload, PAM, udev), accounts, package verification and SUID, web roots, Docker |
| macOS | system, running state, unified logs, launchd persistence, histories, quarantine and TCC |
| ESXi | identity, VIBs and acceptance level, signature check, execInstalledOnly, connections, VMs, accounts and root keys, local.sh and crontabs, all logs |
| vCenter | Linux profile plus SSO/STS/vpxd logs and web application hashes |
| Cisco IOS/XE, NX-OS, ASA | version and image hash, config, logs and command history, network state, guest shell (IOS XE/NX-OS) or memory-region checks (ASA) |
| Junos, FortiOS, PAN-OS | version and integrity, config, admins and VPN users, logs, network state |
| AWS, Azure, GCP, M365 | audit and activity logs, IAM and role assignments, findings, compute and network inventory; for M365: UAL, sign-ins, MFA, OAuth apps, conditional access, inbox and transport rules |

Off by default because of size or sensitivity: full memory, KAPE, UAC,
full file listing or timeline, all .evtx files, NTDS.dit, the vCenter vmdir
database, vm-support bundles, and show tech-support.

## Building

```
make install      # same as ./install.sh
make kits         # every field kit
make binaries     # bare binaries into dist/ (no tools or rules)
make check        # tests, Windows vet, licence register
make test-legacy  # Go 1.20 build used for Windows 7 to 2012 R2
```

Builds are static (`CGO_ENABLED=0`), so the Linux binary also runs on ESXi.
Current Go needs Windows 10 or Server 2016 or later. For older Windows,
build a legacy binary with Go 1.20.

## Known limits of the GUI and the scanner

* **Not run on Windows yet.** The GUI and the scanner were tested on macOS:
  unit tests, plus a live run against real folders. They have not been run on
  Windows; that includes Mark-of-the-Web reading, shadow copies and the UAC
  restart. Run the Windows kit in a test VM before using it on a case.
* **Large folders are trimmed.** Each user-files folder is listed only up to
  20,000 files, 6 levels deep and 5,000 files per directory, and cache and
  package folders are skipped. These limits are reported in the activity log.
* **Hashing sets the scan speed.** On this Mac, 197,000 files took about
  19 minutes before hashing was parallelised. YARA itself took about one
  minute. Point the scan at the folders that matter.
* **Notices are capped.** At most 50 low-score matches are listed per rule;
  the rest are counted. On analysts' machines, rules such as "file named like
  a CVE ID" fire constantly.
* **Some filename IOCs could be skipped.** Patterns that use regex features
  Go doesn't support (such as look-ahead) are skipped and counted. In the
  bundled signature-base set, all 3,849 load.
* **Linux YARA-X is static.** The YARA-X Linux builds are static-pie and need
  no libraries; they were run offline on Alpine (musl) and CentOS 6 (glibc
  2.12). The Windows build needs Windows 10 or later, so the legacy Windows
  kits fall back to indicator scanning if it won't start.
* **Windows on ARM uses the x64 engine.** It runs under Windows emulation,
  because YARA-X v1.23.0 has no ARM build for Windows.

## Known limits

* Network device output is captured through an interactive CLI. Prompt
  detection is tested against a simulated IOS XE device, but not yet against
  every vendor's real hardware. Test each platform in your lab before using it
  on a case.
* M365 cmdlet names follow Microsoft-Extractor-Suite and can change between
  versions.
* Packages are protected in transit by TLS with a pinned certificate, and
  sealed at rest when `encrypt_to` is set (age, lab key). Without it, use
  encrypted storage on the case server and for transport.
* The Arista, Aruba CX, NetScaler and MikroTik profiles are written from vendor
  documentation and not yet run on real devices. The legacy Windows build has
  not yet been run on real Windows 7 / 2008 R2 machines.

## What 0.4 added

* **Clock trust:** clock error measured against the case server, NTP, a time
  read from a trusted clock, or the device over SSH; warnings at 2 minutes;
  corrections applied in the lab (`clock-corrections.json`).
* **Encrypted packages** (age; `ircollect keygen`, `encrypt_to`,
  `verify|decrypt|mulder-prep --identity`).
* **Per-host upload tokens** bound to each machine's source ID, with expiry,
  revocation and `--require-host-tokens`.
* **Fleet mode** for 50–100 machines: a plan on the server, `--fleet` on the
  hosts, a dashboard, and a list of expected hosts not yet seen.
* **Incremental collection** with `--since last|72h|<time>`.
* **Legacy Windows kits** (Go 1.20) for Windows 7 SP1 to 2012 R2, with
  PowerShell 2, WMI and wmic fallbacks.
* **Raw NTFS** reading: `$MFT`, `$J`, `$LogFile`, `$Secure:$SDS` and locked files
  without KAPE or shadow copies; MFT-based user-file listing.
* **E01 disk images** (verified with libewf).
* **EDR allowlist** per kit, and Authenticode / Apple code-signing in the kit
  build; `KAPE_DIR` packages your licensed KAPE.
* **New platforms:** Arista EOS, Aruba AOS-CX, NetScaler, MikroTik,
  Kubernetes, Okta.
* **Remote file timestamps** for SSH copies (GNU, BusyBox and BSD).

See the user guide, chapter 21.
