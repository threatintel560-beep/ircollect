# ircollect User Guide

Version 0.4.0 (collector+mulder) · for incident responders, field operators and lab analysts

---

## Contents

1. [What ircollect is](#1-what-ircollect-is)
2. [Key ideas](#2-key-ideas)
3. [Before the engagement](#3-before-the-engagement)
4. [Running the case server](#4-running-the-case-server)
5. [Collecting from a workstation or server with the GUI](#5-collecting-from-a-workstation-or-server-with-the-gui)
6. [Collecting with the text menu or unattended](#6-collecting-with-the-text-menu-or-unattended)
7. [Collecting from ESXi](#7-collecting-from-esxi)
8. [Collecting from vCenter](#8-collecting-from-vcenter)
9. [Collecting from routers, firewalls and VPN gateways](#9-collecting-from-routers-firewalls-and-vpn-gateways)
10. [Collecting from cloud tenants](#10-collecting-from-cloud-tenants)
11. [After collection: transfer, verify, decode](#11-after-collection-transfer-verify-decode)
12. [Inside a package](#12-inside-a-package)
13. [What each category collects](#13-what-each-category-collects)
14. [Customising profiles, rules and tools](#14-customising-profiles-rules-and-tools)
15. [What ircollect changes on a machine](#15-what-ircollect-changes-on-a-machine)
16. [Troubleshooting](#16-troubleshooting)
17. [Command reference](#17-command-reference)
18. [Known limits](#18-known-limits)
19. [Full captures: disk images, memory, packets](#19-full-captures-disk-images-memory-packets)
20. [Analysing with Mulder](#20-analysing-with-mulder)
21. [Field operations: sites, security products and old systems](#21-field-operations-sites-security-products-and-old-systems)

---

## 1. What ircollect is

ircollect collects incident-response evidence without installing anything.
One program, built for each operating system, does four jobs:

| Job | Command | Runs where |
|---|---|---|
| Collect from the machine it runs on | `ircollect` (GUI) or `ircollect collect` (text) | Windows, Linux, macOS, ESXi, vCenter |
| Collect from devices that can't run programs | `ircollect remote` | A jump host, reaching routers, firewalls, VPNs, ESXi and appliances over SSH |
| Collect from cloud tenants | `ircollect cloud` | A lab workstation with read-only cloud access |
| Receive, store and check evidence | `ircollect serve`, `ircollect verify` | A case server in the client network; the lab |

Each collection produces **one package** (a zip) per source. Every file in
the package is tied to the source by a stable **source ID** and a SHA-256
hash. The package goes to the **case server** over a pinned TLS connection,
and from there to your lab, where `ircollect verify` proves nothing changed.

The operator decides what is collected. Nothing leaves the machine until the
operator sends it.

---

## 2. Key ideas

**Source ID.** An identifier built from hardware and OS identifiers: SMBIOS
UUID, serial number, Windows MachineGuid, `/etc/machine-id`, the ESXi system
UUID or a router's chassis serial. Example: `src-d13084e84fb10d9e`. The same
machine gets the same ID on every run, even if its IP address or hostname
changes. Cloud sources use the account or tenant, e.g. `aws-123456789012`.
If a machine has no usable hardware identifiers, the ID falls back to the
hostname and MAC addresses, and the fingerprint says so.

**Profile and category.** A *profile* is the collection plan for one platform
(`windows`, `esxi`, `cisco-ios` and so on). It is split into *categories*
(`windows/eventlogs`, `windows/registry` and so on). Each category contains
*items*, which are single commands or file sets. Profiles are chosen
automatically from the machine's fingerprint; a vCenter appliance, for
example, gets both `linux` and `vcsa`.

**Package.** One zip per source per run:
`<case>_<hostname>_<source-id>_<UTC time>.zip`, plus a `.sha256` file and a
copy of the manifest alongside it.

**Manifest.** `manifest.json` inside each package. It lists every step that
ran (command, timing, exit code, error) and every artifact (path, SHA-256,
original path, size and modified time, source ID).

**Case server.** `ircollect serve` on a machine you control inside the client
network. It re-hashes every upload, files it by case and source, and writes a
receipt to a hash-chained ledger.

**Neutralised files.** Files that may be malicious (chosen user files, scan
hits) are stored XOR-encoded with an `.ircq` extension, so antivirus doesn't
delete the package and nobody can open them by double-clicking. The manifest
records both the stored hash and the original hash. `ircollect decode`
restores them in the lab.

**Findings.** Threat-scan results, scored the THOR way:

| Score | Level |
|---|---|
| 80 and above | alert |
| 60–79 | warning |
| below 60 | notice |

---

## 3. Before the engagement

### 3.1 Authorisation

Get written authorisation for:

- the hosts, devices and tenants in scope
- the categories you will collect. Call out the sensitive ones by name:
  NTDS.dit (all domain password hashes), the vCenter SSO database, memory
  images, user files, and `/etc/shadow` and the SAM hive
- where evidence will be stored and who may handle it

### 3.2 Pick the right kit

Kits are in `dist/kits/` (build them with `scripts/build-kit.sh`):

| Kit | Use for |
|---|---|
| `ircollect-kit-windows-amd64` | Windows 10/11, Server 2016 and later (x64) |
| `ircollect-kit-windows-arm64` | Windows on ARM |
| `ircollect-kit-windows-legacy-amd64` / `-386` | Windows 7 SP1, 8.1, Server 2008 R2, 2012, 2012 R2 (see [21.6](#216-old-windows-7-81-server-2008-r2-2012-r2)) |
| `ircollect-kit-linux-amd64` | Linux x64, ESXi, vCenter, Linux-based appliances, Linux jump hosts |
| `ircollect-kit-linux-arm64` | Linux on ARM |
| `ircollect-kit-darwin-arm64` / `-amd64` | macOS, Apple silicon / Intel |

The normal Windows kits need Windows 10 / Server 2016 or later; use the
legacy kits for older versions.

Each kit contains:

```
ircollect(.exe)            the collector
ircollect.json.example     settings template
README.txt                 one-page quick start
SHA256SUMS                 hash of every file in the kit
rules/yara/                YARA rules (YARA Forge core)
rules/iocs/                hash, filename and C2 indicators (signature-base)
rules/SOURCES.txt          where the rules came from
tools/yara-x/yr(.exe)      YARA-X scanning engine
tools/README.txt           where to put optional tools
LICENSES/                  licences of bundled third-party content
EDR-ALLOWLIST.md / .csv    hashes, signers and expected behaviour for the security team
```

### 3.3 Check the kit before you leave

```
cd ircollect-kit-windows-amd64
shasum -a 256 -c SHA256SUMS          # macOS / Linux
```

On Windows, compare with `Get-FileHash -Algorithm SHA256 <file>`. Keep a copy
of `SHA256SUMS` in your case notes. It proves which collector version and
rule set you used.

### 3.4 Fill in the settings file

Copy `ircollect.json.example` to `ircollect.json` in the kit folder. The
collector reads it automatically, so field staff don't have to type anything:

```json
{
  "case": "ACME-2026-014",
  "operator": "field-team-1",
  "server": "https://10.0.5.20:8443",
  "token": "the token you give to ircollect serve",
  "pin": "the pin printed by ircollect serve"
}
```

Other keys you can set: `out`, `tools`, `rules`, `profiles_dir`, `insecure`.
Flags on the command line override the file.

> `ircollect.json` contains the case token. Treat a kit with a filled-in
> settings file as sensitive, and delete or wipe it after the engagement.

### 3.5 Optional tools

Put these in `tools/` if you have them (see `tools/README.txt`):

| Tool | Location | Enables |
|---|---|---|
| KAPE | `tools/KAPE/kape.exe` | `windows/kape`: raw NTFS ($MFT, $J, locked files) |
| winpmem | `tools/winpmem*.exe` | `windows/memory` |
| AVML | `tools/avml` | `linux/memory` |
| UAC | `tools/uac/uac` | `linux/uac` |
| Sysinternals Autoruns | `tools/autorunsc64.exe` | Autoruns item in `windows/persistence` |
| THOR Lite (licensed) | `tools/thor-lite/` | `*/thor_lite` |

### 3.6 Accounts you will need

| Target | Account |
|---|---|
| Windows | Local or domain administrator |
| Linux, macOS, vCenter | root (via `sudo`) |
| ESXi | root, or an account with administrator role and SSH access |
| Cisco IOS/NX-OS | Privilege 15, or privilege 1 plus the enable password |
| Cisco ASA | A user plus the enable password |
| Junos, FortiOS, PAN-OS | A read-only administrator profile is enough |
| AWS | `SecurityAudit` or `ReadOnlyAccess` |
| Azure | Reader plus Security Reader on the subscription |
| GCP | Viewer, Security Reviewer, Private Logs Viewer |
| Microsoft 365 / Entra | Global Reader plus audit log access, or an app registration with read-only Graph and Exchange permissions |

---

## 4. Running the case server

Run it on a machine you control inside the client network: a laptop you
bring, or a VM the client gives you. It needs an encrypted disk with space
for all packages.

### 4.1 Start it

Generate a long random token and start the server:

```
openssl rand -hex 24                 # or any 32+ character random string
ircollect serve --listen :8443 --store /evidence/ACME-2026-014 \
                --token <token> --hosts 10.0.5.20,ir-case-01
```

It prints:

```
ircollect case server 0.2.0
  Listening  https://:8443
  Store      /evidence/ACME-2026-014
  Pin        abd88e29bcbf3b00cff9fee0321b125db37a4414caf3db16424f3c3957c98d1f
```

Give collectors the server address, the token and the **pin**. The pin is the
SHA-256 of the server's certificate. Collectors refuse to talk to any other
certificate, so a fake server or someone intercepting the traffic can't
receive evidence.

| Option | Meaning |
|---|---|
| `--listen` | Address and port (default `:8443`). Open this port in the host firewall. |
| `--store` | Evidence folder. The certificate and ledger live here too. |
| `--token` | Shared secret, at least 16 characters. You can set `IRCOLLECT_TOKEN` instead. |
| `--hosts` | Names and IPs to put in the certificate (informational; the pin is what counts). |
| `--max-gb` | Reject uploads larger than this. |

The certificate is created once per store and reused, so restarting the
server keeps the same pin.

### 4.2 What it does with each upload

1. Checks the token.
2. Streams the upload to a temporary file while hashing it.
3. Compares the hash with the one the collector sent, and rejects a mismatch.
4. Checks that the manifest's source ID and case match the upload.
5. Stores the package read-only as
   `<store>/<case>/<source-id>_<hostname>/<package>.zip`, plus `.sha256` and
   `.manifest.json` files next to it.
6. Appends a receipt to `<store>/ledger.jsonl`: time, sender address, hashes,
   clock difference between collector and server, and any warnings.

If a package is uploaded twice, the second upload is recognised as a
duplicate and not stored again.

### 4.3 Watching it

Each upload prints a line in the console:

```
received #12 ACME-2026-014_FIN-WS-042_src-7a1c..._20261128T101533Z.zip (FIN-WS-042, src-7a1c...)
from 10.0.8.31:51544: 48213765 bytes sha256 5ad2... skew 2s []
```

A `skew` of more than a few minutes means the collector's clock is off. Note
it in the case file, because timelines from that machine need correcting.

---

## 5. Collecting from a workstation or server with the GUI

### 5.1 Start it

| OS | How |
|---|---|
| Windows | Right-click `ircollect.exe` → **Run as administrator**. (Double-clicking also works; the GUI offers a restart as administrator.) |
| macOS | In Terminal, in the kit folder: `sudo ./ircollect gui`, or `./ircollect` and use "Restart as administrator" |
| Linux desktop | `sudo ./ircollect gui` |

A console window shows the address, e.g.
`http://127.0.0.1:55130/?t=8cf74f85…`, and the browser opens it. **Keep the
console window open**; closing it stops the collector.

The GUI listens only on this computer's loopback address and needs the random
code in the address. Nothing is reachable from the network. If the browser
doesn't open, copy the address into one.

The left side shows seven steps. A tick marks completed steps, and you can move
between them in any order. The job status and the **Close collector** button
are at the bottom left.

### 5.2 Step 1: Case details

| Field | Notes |
|---|---|
| Case ID | Letters, digits, `.`, `_`, `-` only. Required. Becomes part of every file name. |
| Collected by | Your name or team. Recorded in the manifest. |
| Look back (days) | How far back time-limited logs and the "recent" flag for user files go. Default 30 in the GUI. |
| Case server address, token, pin | From section 4. Leave the address empty to keep the package on the machine or USB drive. |

Press **Save**, then **Test connection**. A green message means the server is
reachable and accepted the pin and token. If it fails, see
[Troubleshooting](#16-troubleshooting). You can still collect; the package
stays local.

### 5.3 Step 2: This machine

Shows how the machine was identified: source ID, hostname, platform, hardware,
serial, domain, addresses, time zone and **detected roles**, for example
`domain-controller`, `iis`, `exchange` or `sysmon`. The roles decide which
extra categories appear in step 3.

If you are not administrator, a yellow banner explains what will fail.
**Restart as administrator** shows the system prompt (UAC on Windows, a
password dialog on macOS, pkexec on Linux), starts an elevated copy with your
settings, and moves the page to it.

### 5.4 Step 3: What to collect

Categories are grouped by profile. Defaults are pre-ticked.

- **Tick or untick** a category to include or exclude it.
- **Show N items** opens a category so you can switch off individual
  commands or file sets.
- **Defaults / All / None** reset the selection.
- **Estimate size** lists the files each selected category would copy and
  shows the counts and sizes, without copying anything. Use it on servers
  with very large logs.

Badges:

| Badge | Meaning |
|---|---|
| `needs admin` | Will mostly fail without administrator rights |
| `sensitive` | Hover for the warning, e.g. NTDS.dit contains every domain password hash |
| `N files · size` | The size estimate |

Section 13 lists what each category collects.

### 5.5 Step 4: User files

Social-engineering payloads land where users receive files. This step lists
them so you choose exactly what to copy.

1. Set **Changed within (days)** and **Largest file to copy (MB)**.
2. Press **Find user files**. It lists the following, by OS:

   | OS | Folders |
   |---|---|
   | Windows | `Downloads`, `Desktop`, `Documents`, Outlook attachment caches (`INetCache\Content.Outlook`, new Outlook `Olk\Attachments`), `%TEMP%`, `C:\Users\Public` |
   | macOS | `Downloads`, `Desktop`, `Documents`, Mail and Outlook attachment folders, `/Users/Shared`, `/private/tmp` |
   | Linux | `Downloads`, `Desktop`, `Documents` in home folders, `/tmp`, `/var/tmp`, `/dev/shm` |

3. For every file you see its size, modified time, type, and **where it was
   downloaded from**, when the system recorded it:
   - Windows: Mark-of-the-Web (`Zone.Identifier`), with the download URL,
     referring page and zone
   - macOS: quarantine and where-from attributes, with the URL, referrer and
     the app that downloaded it
   - Linux: `user.xdg.origin.url`, where the browser set it

4. Files are **suggested** (pre-ticked) when they are a risky type, changed
   recently, and under the size limit. Risky types include executables,
   scripts, disk images (ISO/IMG/VHD), archives, macro documents, OneNote,
   shortcuts (LNK/URL), HTML, MSC and others. A downloaded file of an unusual
   type is also treated as risky; downloaded photos, video and plain text are
   not.

5. Use the **Show** filter (*Suggested and selected*, *Risky file types*,
   *Downloaded (has origin)*, *Everything*) and the search box to review.
   Tick or untick files. **Select suggested / Select all risky / Select
   none** change the selection in bulk.

Ticked files are copied neutralised. The full list, ticked or not, with
hashes and origins, goes into the package as `artifacts/_userfiles/inventory.csv`
and `inventory.jsonl`.

Very large folders are limited:

- each folder is listed up to 20,000 files
- at most 6 levels deep
- at most 5,000 files from any single directory
- cache, `node_modules`, virtualenv and package folders are skipped

The activity log says when a limit was hit.

### 5.6 Step 5: Threat scan

A sweep in the style of THOR Lite, run **before** collecting, so you can
include files that match and leave everything else alone.

The status boxes show what the kit contains:
- the YARA-X engine
- the number of rule files
- the number of hash, filename and C2 indicators
- whether THOR Lite was found

1. **Folders to scan** default to user-writable places where droppers, web
   shells and staged tools usually sit:

   | OS | Default folders |
   |---|---|
   | Windows | `C:\Users`, `C:\ProgramData`, `C:\Windows\Temp`, `C:\Windows\Tasks`, `C:\PerfLogs`, `C:\inetpub`, `C:\Windows\Tracing` |
   | macOS | `/Users`, `/private/tmp`, `/private/var/tmp`, launch agent and daemon folders, `/Library/Application Support`, `/usr/local/bin` |
   | Linux | `/tmp`, `/var/tmp`, `/dev/shm`, `/home`, `/root`, `/var/www`, `/srv`, `/opt`, `/usr/local/bin`, cron and systemd folders |

   Edit the list (one folder per line, `*` allowed) to narrow or widen it.
   The kit folder and the output folder are never scanned.
2. **Skip files larger than** (default 64 MB). Names of larger files are
   still checked against filename indicators.
3. **Pre-select matches scoring at least** (default 60, i.e. warnings and
   alerts).
4. Press **Start scan**. **Stop scan** cancels it.

What runs:

| Check | How |
|---|---|
| Filename indicators | Path patterns from signature-base, case-insensitive, Windows and Unix paths |
| Hash indicators | MD5, SHA-1 and SHA-256 of every file, compared with known-bad hashes (score 100) |
| YARA | YARA-X runs the kit's rules over every file in the list; rule metadata gives the description, author and score |

Speed: hashing uses half the CPU cores so the machine stays usable, and disk
speed sets the pace. YARA itself is fast (about 200,000 files in about a
minute on a recent laptop). Expect minutes for a workstation and up to an
hour for a large file server.

**Reading the results:**

- Results are sorted by score. Alerts and warnings are shown by default;
  tick **Show notices** to see low-score matches too.
- At most **50 notices per rule** are listed, and the rest are counted. This
  keeps one noisy rule from burying real alerts. For example, the rule
  "file named like a CVE ID" fires constantly on analysts' machines.
- **Matches per rule** shows which rules fired most.
- Each row shows the file, its size and time, the rule, its description,
  where the file was downloaded from (if known) and its SHA-256.
- Tick **Include** for the files you want in the package. They are copied
  neutralised, and all findings (included or not) go into
  `artifacts/_scan/findings.jsonl`.

> A match is a lead, not a verdict. Security tools, exploit collections and
> pentest material match rules too. Note the context in your case file.

### 5.7 Step 6: Disk, memory, network

Full captures, for when triage isn't enough. See
[section 19](#19-full-captures-disk-images-memory-packets) for details.

- **Disk image:** pick a disk from the list (the system disk is marked),
  optionally a split size, and whether to verify after writing.
- **Memory:** one button, when a memory tool is available for this OS.
- **Packet capture:** interface, duration and size limit.

Each capture goes into its own folder next to the package, with
`acquisition.json`. Captures are **not uploaded**; carry them on an encrypted
drive.

### 5.8 Step 7: Collect and send

The summary shows how many categories, user files and scan matches are
selected, and the case ID.

1. Press **Start collection**. The activity log streams each step:
   - `+` means done
   - `-` means skipped, with the reason, e.g. "no matching files" or
     "tool not found"
   - `x` means failed, with the error
2. **Stop and package what was collected** ends early and still builds a
   valid package.
3. When it finishes, the **Package ready** card shows:
   - the zip path, size and SHA-256
   - the number of files
   - steps run and failed
   - threat findings (alerts, warnings, notices, C2 hits)
   - **N steps had problems**, which opens the list of failures
4. Press **Send to case server**. On success you see the stored path and
   receipt number, and that the server verified the hash. If it fails, the
   package stays at the shown path. Retry, or carry it out on the drive and
   use `ircollect push` later.
5. Press **Finish and close** to stop the collector.

After collection, every collected artifact is checked against the C2
indicators: connection tables, DNS caches, browser history, logs and so on.
Hits are listed in `artifacts/_scan/c2-hits.jsonl` and counted on the card.

---

## 6. Collecting with the text menu or unattended

Use the text interface on servers without a desktop, over SSH or remote
shells, and for scripted collection across many hosts.

### 6.1 Interactive text menu

```
sudo ./ircollect collect
```

It identifies the machine, asks for the case ID if there's no settings file,
and shows a numbered list:

```
  Windows host
    1 [x] System information      OS, patches, installed software, time settings
    2 [x] Running state           Processes with command lines and hashes, ...
   ...
  Type numbers to toggle (e.g. 3 5-7), a = all, n = none, d = defaults,
  i <n> = details, Enter = start collection, q = quit
```

| Key | Action |
|---|---|
| `3` / `3 5-7` / `3,5` | Toggle those categories |
| `a` / `n` / `d` | All / none / defaults |
| `i 4` | Show the items of category 4 |
| Enter | Start |
| `q` | Quit without collecting |

Categories with warnings show `[!]` and print the warning before starting.

### 6.2 Unattended

```
ircollect collect --defaults --yes
ircollect collect --only windows/eventlogs,windows/registry,windows/persistence --yes
ircollect collect --all --skip windows/file_listing,windows/ntds --yes
ircollect collect --defaults --no-push --out D:\evidence --yes
```

| Flag | Meaning |
|---|---|
| `--defaults` | Default categories, no menu |
| `--all` | Every category (combine with `--skip`) |
| `--only a,b` | Exactly these categories (`profile/category` or just `category`) |
| `--skip a,b` | Leave these out |
| `--yes` | Don't ask for confirmation |
| `--no-push` | Don't upload; keep the package in `--out` |
| `--days N` | Time window for time-limited logs (default 90 in the text interface) |
| `--keep` | Keep the unzipped folder as well as the zip |
| `--no-shadow` | Windows: never create a shadow copy (locked files will fail) |
| `--profile a,b` | Use these profiles instead of auto-detection |

With no terminal attached (for example when run by a deployment tool) and no
selection flag, the default categories are collected.

### 6.3 Many hosts

ircollect has no agent. To cover a fleet, run the binary through what the
client already uses:

- **Windows:** a scheduled task through GPO, SCCM/Intune, or PsExec / WinRM
  from an admin host. Point them at the kit on a read-only share.
- **Linux:** an SSH loop or the client's configuration management.

Each run uploads to the case server, which files it under its own source ID.
Use `--defaults --yes` and a settings file with the server details, or
better, **fleet mode** ([21.4](#214-fleet-mode-50100-machines)): one plan on the
server, a live dashboard, and a list of machines not yet seen.

---

## 7. Collecting from ESXi

ESXi supports two methods. **Over SSH is recommended**: nothing is placed on
the host, and it works when ESXi blocks unsigned programs.

### 7.1 Over SSH (from a jump host)

1. Enable SSH on the host temporarily (DCUI, the host client, or vCenter), and
   note this in the case log.
2. From the jump host:
   ```
   ./ircollect remote --host esx01.client.local --user root
   ./ircollect remote --host 10.0.1.21 --user root --key ~/.ssh/ir_ed25519
   ```
3. ircollect detects ESXi from `uname`, reads the system UUID, serial,
   hardware and hostname, and shows the ESXi categories.
4. Files are copied with `cat` over SSH. `/vmfs`, where the VM disks live, is
   never read.
5. Disable SSH again afterwards if the client wants that.

### 7.2 On the host

1. Copy the **Linux x64** binary (`ircollect-kit-linux-amd64/ircollect`) to a
   datastore, for example with `scp ircollect root@esx01:/vmfs/volumes/datastore1/ircollect/`.
2. On the host:
   ```
   cd /vmfs/volumes/datastore1/ircollect
   chmod +x ircollect
   ./ircollect collect --out /vmfs/volumes/datastore1/ircollect/out
   ```
   Always write output to a datastore. ESXi's RAM disk is small and fills
   quickly.
3. If you get `Operation not permitted`, the host has `execInstalledOnly` on
   (the ESXi 8 default). Use SSH instead.

### 7.3 What it collects

| Category | Contents |
|---|---|
| `esxi/system` | Version, hardware, uptime, time, boot device, bootbanks, syslog configuration, firewall rules, non-default advanced settings, network configuration |
| `esxi/integrity` | Installed VIBs, acceptance level, `execInstalledOnly`, encryption, secure boot, VIB signature check, files changed in the last N days outside datastores, temp folders |
| `esxi/volatile` | Processes, network connections, ARP, open files and sockets (VMCI/vsock backdoors), VMs and running VM processes |
| `esxi/accounts` | Accounts and permissions, shell time-out settings, `esxAdminsGroup`, `/etc/passwd`, `/etc/shadow`, SSH configuration, root's `authorized_keys` |
| `esxi/persistence` | `/etc/rc.local.d` (`local.sh`), `init.d` listing and hashes, crontabs, hostd/vpxa configuration |
| `esxi/logs` | All of `/var/run/log`, `/var/log` and `/scratch/log` (hostd, vpxa, auth, shell, vmkernel, vobd, syslog) |
| `esxi/threat_scan` (off) | IOC scan of temp, scratch, start-up and VMware folders; YARA too, if it runs |
| `esxi/vm_support` (off) | VMware's full support bundle |

**VM memory without touching the VM:** take a snapshot **with memory** from
vCenter or the host client, then copy the `.vmem` / `.vmsn` files to the lab
and analyse them with Volatility. Snapshots change the datastore, so
document them. ircollect doesn't do this automatically.

---

## 8. Collecting from vCenter

The appliance runs Photon Linux. You get the `linux` profile plus `vcsa`.

1. SSH to the appliance as root. If you land in `appliancesh`, type `shell`.
2. Copy the Linux x64 binary over and run:
   ```
   ./ircollect collect --out /storage/ircollect
   ```
3. Or collect remotely with `ircollect remote --host vcsa01 --user root`. This
   needs root's login shell set to bash; with `appliancesh`, remote
   collection can't run commands.

| Category | Contents |
|---|---|
| `vcsa/identity` | Version, node type, machine ID, SSO domain, PNID, service status |
| `vcsa/logs` | All of `/var/log/vmware` and `/storage/log/vmware` (SSO, STS, vpxd, envoy/rhttpproxy, vSphere UI), audit and auth logs |
| `vcsa/web_integrity` | Hashes of recently changed JSP/JAR/class/script files in vCenter web applications; executables not owned by any package |
| `vcsa/vmdir_db` (off, sensitive) | The SSO directory database (`data.mdb`): SSO users and signing material. Collect only with explicit approval. |

For token forgery and rogue SSO admin accounts, the key evidence is in the
SSO/STS logs and the `@vsphere.local` accounts.

---

## 9. Collecting from routers, firewalls and VPN gateways

These can't run programs, so `ircollect remote` drives their command line
over SSH from a jump host. **Only read-only commands run.** The only settings
changed are session-only ones like `terminal length 0`. The configuration is
never modified.

### 9.1 Run it

```
./ircollect remote --host 10.0.0.1 --user ir-readonly
./ircollect remote --host 10.0.0.2 --user admin --enable
./ircollect remote --host fw01 --user ir --port 2222 --host-key SHA256:Qx4...
```

- **Password:** asked for securely. For scripts, set `IRCOLLECT_SSH_PASSWORD`.
- **Enable password:** use `--enable`, or set `IRCOLLECT_ENABLE_PASSWORD`.
- **Host key:** the device's SSH host key is shown and recorded in the
  package. `--host-key` refuses to connect if it differs, which you should use
  when you have the fingerprint from the client.
- **Old devices:** legacy SSH algorithms are accepted, because old network
  equipment often needs them. The client is read-only.

### 9.2 How the device is recognised

1. It tries `uname -a`. A Linux or ESXi shell means the host profiles are
   used, with files copied over SSH.
2. Otherwise it opens an interactive CLI and tries `show version`,
   `get system status` (FortiOS) and `show system info` (PAN-OS).
3. It reads the hostname, serial, version, model and running image from the
   output. The serial gives the device a stable source ID.

If the device isn't recognised, run `ircollect profiles` and force one with
`--profile cisco-ios` (or another).

### 9.3 Per platform

**Cisco IOS / IOS XE** (`cisco-ios`):

| Category | Contents |
|---|---|
| `identity` | `show version`, clock, inventory, **running image MD5** (`verify /md5`), software authenticity, platform integrity, file systems, `dir bootflash:` / `flash:` |
| `config` | Running and startup config, archive and change log |
| `access` | Logging buffer, users, SSH sessions, **command history of all users**, AAA, SNMP users |
| `network` | Interfaces, routes, ARP, NAT, control-plane open ports, TCP connections, ACLs, VPN sessions, **packet captures on the device**, SPAN/ERSPAN, BGP, CDP |
| `processes` | CPU and memory per process, platform processes |
| `guestshell` | App-hosting status, IOx, plus inside the guest shell: processes, connections, accounts, cron, shell history, recently changed files, temp folders |
| `tech` (off) | `show tech-support` |

Use a privilege-15 account, or `--enable`, so `show running-config` works.

**Cisco NX-OS** (`cisco-nxos`): version, modules, image SHA-512, bootflash;
running and startup config, features; log file, **accounting log** (every
command typed), users; interfaces, routes and ARP in all VRFs, sockets, ACLs,
processes; guest shell and `run bash` checks.

**Cisco ASA** (`cisco-asa`). Always use `--enable`.

| Category | Contents |
|---|---|
| `identity` | Version, clock, inventory, **image SHA-512**, all file systems, crash info |
| `implant_checks` | `show memory region`, `show checkheaps`, `show kernel process detail`, `show asp table socket` (the checks published for ArcaneDoor-style implants) |
| `config` | Running and startup config |
| `access` | Logging buffer, SSH sessions, VPN sessions, AAA servers |
| `network` | Connections, NAT, routes, ARP, interfaces |

**Juniper Junos** (`junos`): version and chassis hardware; storage;
verified-exec state; files in `/var/tmp` and home directories;
configuration as `set` commands; commit history; `messages`,
**interactive-commands**, authlog; system processes and connections;
interfaces, routes, ARP, SRX flows. Also run Juniper's own malware
removal tool as they advise; ircollect doesn't run it.

**FortiGate / FortiOS** (`fortios`): system status, performance, crash log,
`fnsysctl` listings of `/data`, `/data/lib`, `/bin` (symlink-persistence
checks); full configuration; logged-in admins, admin accounts, SSL-VPN and
IPsec sessions; interfaces, routes, ARP, session statistics, HA; process
snapshot. Log in to the global context on devices with VDOMs. Pull traffic
and event logs from FortiAnalyzer or the syslog server too.

**Palo Alto / PAN-OS** (`panos`): system info, software status, disk,
files; running config; admins, job history, system, config and auth logs,
GlobalProtect users; interfaces, routes, ARP, sessions. Export a full
tech-support file from the web UI separately if needed.

**F5 BIG-IP** (`f5-bigip`, plus `linux`): needs an account with the bash
shell. Collects version and hotfixes, users and auth sources, the full
configuration, connection table, `/config` files, and management-plane logs
(restjavad, httpd, audit, ltm, secure, webui).

### 9.4 Without a shell, no files

Network CLIs can't copy files. Everything comes from command output, saved as
one text file per command. Device logs are only what the device keeps in
memory or flash, so also ask the client for their syslog / SIEM copies.

---

## 10. Collecting from cloud tenants

Run `ircollect cloud` on a lab workstation that has the provider's CLI,
signed in with the read-only access the client granted. Nothing is installed
in the tenant.

```
./ircollect cloud                         # checks every provider and lists what's ready
./ircollect cloud --provider aws --aws-profile client-ro
./ircollect cloud --provider azure
./ircollect cloud --provider gcp
./ircollect cloud --provider m365 --tenant contoso.onmicrosoft.com
./ircollect cloud --provider m365 --tenant contoso.onmicrosoft.com --app-id <id> --cert-thumbprint <thumb>
```

`--days` sets the time window (default 90; Azure's activity log stops at 90).

| Provider | Needs | Collects |
|---|---|---|
| AWS | `aws` CLI, signed in | Caller identity, IAM authorisation details, credential report, SAML providers, organisation; CloudTrail trails and management events **per region**; GuardDuty detectors, Security Hub; EC2 instances, security groups, flow-log configuration, Lambda; S3 buckets |
| Azure | `az login` | Activity log; role assignments and custom roles; resources, VMs, NSGs, public IPs; Defender for Cloud alerts |
| GCP | `gcloud auth login` and a project set | Cloud Audit Logs; IAM policy and service accounts; instances and firewall rules |
| M365 / Entra | PowerShell 7 with `Microsoft-Extractor-Suite` | Unified Audit Log; Entra sign-in and audit logs; users, admin role holders, MFA, risky users and detections; OAuth permissions; Conditional Access; inbox rules, transport rules, message trace |

**M365 sign-in.**
- Without `--app-id`, you sign in once with a device code shown in the
  console, for Exchange Online and then for Graph.
- With `--app-id` and `--cert-thumbprint`, it uses the client's app
  registration and its certificate.
- All selected items run in one PowerShell session, so you sign in only
  once.

> Entra sign-in logs may only go back 7–30 days depending on licences.
> Collect them on day one.

The source ID is the account or tenant (`aws-<account>`, `azure-<subscription>`,
`gcp-<project>`, `m365-<tenant>`).

---

## 11. After collection: transfer, verify, decode

### 11.1 Packages that weren't sent

```
./ircollect push ircollect-output/*.zip
```

Uses the server, token and pin from `ircollect.json` or the flags. Each
package's case and source are read from the manifest file next to it.
Packages already on the server are reported as duplicates.

### 11.2 Moving the store to the lab

1. Stop `ircollect serve`.
2. Copy the whole store folder (packages, `ledger.jsonl`, `server.crt`) to an
   encrypted drive, or across a secure link.
3. Fill in a chain-of-custody form: who, when, from where to where, drive
   serial, and the SHA-256 of `ledger.jsonl`.

### 11.3 Verify in the lab

```
./ircollect verify /evidence/ACME-2026-014
./ircollect verify one-package.zip
```

It checks:
- the ledger's hash chain: no receipts removed, edited or reordered
- each package's hash against its receipt
- every artifact inside each package against its manifest hash
- that every artifact carries its package's source ID
- that no zip exists in the store without a receipt

`All hashes match. Ledger chain intact.` means the evidence is exactly what
was collected. Any problem is listed, and the exit code is non-zero.

### 11.4 Restoring neutralised files

Do this **only in an isolated analysis environment**. The result is the
original, possibly malicious file.

```
./ircollect decode artifacts/_selected/user-files/files/C/Users/bob/Downloads/invoice.iso.ircq invoice.iso
```

It prints the SHA-256 of the restored file; compare it with `orig_sha256` in
the manifest.

---

## 12. Inside a package

```
ACME-2026-014_FIN-WS-042_src-7a1c…_20261128T101533Z/
  manifest.json            every step and every artifact, with hashes
  fingerprint.json         everything known about the source
  collection.log           timestamped log of the run (UTC)
  artifacts/
    windows/eventlogs/evtx/Security.evtx, …
    windows/registry/user_hives/files/C/Users/bob/NTUSER.DAT
    windows/persistence/tasks/schtasks.csv
    …                      <profile>/<category>/<item>/
    _selected/user-files/files/…/invoice.iso.ircq     chosen in the GUI (neutralised)
    _selected/scan-hits/files/…/stage2.dll.ircq       scan matches (neutralised)
    _userfiles/inventory.csv, inventory.jsonl         every user file found, with origin
    _scan/findings.jsonl, scan-result.json            threat-scan results
    _scan/c2-hits.jsonl                               C2 indicators found in collected evidence
```

Copied files keep their original path under `files/`, e.g.
`files/C/Users/bob/…` or `files/var/log/…`. Command output is saved as
`<item>.txt`; error output, when there is any, goes in `<item>.stderr.txt`.

**Manifest, per artifact:**

| Field | Meaning |
|---|---|
| `path` | Location inside the package |
| `source_id` | The machine it came from |
| `category`, `item` | What collected it |
| `size`, `sha256` | Of the stored bytes |
| `orig_path`, `orig_mtime`, `orig_size` | Of the original file |
| `via_shadow_copy` | Read from a Windows shadow copy because it was locked |
| `truncated` | Cut at the item's size limit |
| `encoding`, `orig_sha256` | For neutralised files: the encoding and the original file's hash |
| `reason` | Why the operator included it (e.g. scan rule, download URL) |

**Manifest, per step (`actions`):** category, item, command, start and end
time, exit code, error, or skip reason.

**Manifest, top level:** schema version, tool version and the SHA-256 of the
collector binary, case, operator, mode, profiles and categories used,
collector time zone, findings summary, notes.

---

## 13. What each category collects

`*` = selected by default. Run `ircollect profiles --all` to see every item.

### Windows

| Category | Contents |
|---|---|
| `system` * | systeminfo, installed updates and software, time zone and time sync, environment |
| `volatile` * | Processes with command lines and owners; hashes and signatures of running binaries; loaded DLLs; services per process; netstat with processes; TCP/UDP endpoints; DNS cache; ARP; routes; interfaces; sessions; shares; named pipes |
| `eventlogs` * | 44 key logs exported with `wevtutil`: Security, System, Application, PowerShell, Sysmon, Task Scheduler, WMI, RDP (4 logs), WinRM, Defender, BITS, SMB, NTLM, firewall, DNS client, CodeIntegrity, AppLocker, LSA, CAPI2, OpenSSH, **VHDMP** (ISO/VHD mounts), **SmartScreen**, AppX, PrintService; plus Directory Service, DNS Server, DFS-R, ADWS and AD FS where present |
| `eventlogs_all` | Every `.evtx` file |
| `registry` * | SYSTEM, SOFTWARE, SAM, SECURITY (`reg save`); every user's NTUSER.DAT and UsrClass.dat with transaction logs; Amcache |
| `execution` * | Prefetch, SRUM, PCA, PowerShell history, Recent files and jump lists, RDP bitmap cache, WER reports, **USN journal**, BITS jobs |
| `persistence` * | Services, scheduled tasks (list and XML), autostart registry locations (Run keys, Winlogon, IFEO, LSA, print monitors and more, for all users), WMI subscriptions, startup folders, drivers, Autoruns if in `tools` |
| `accounts` * | Local users, admin/RDP/WinRM group members, user profiles, saved credential names, `whoami /all` |
| `network_config` * | Firewall profiles and rules, **port proxies**, WinHTTP proxy, hosts file, Wi-Fi profiles |
| `defender` * | Status, **exclusions**, detections, MPLog files, registered antivirus |
| `suspicious_files` * | Hashes of executables and scripts in Users, ProgramData, Temp and similar |
| `user_files` * | User-delivered files with Mark-of-the-Web (see 5.5; without the GUI the suggested files are copied automatically) |
| `browsers` * | Chrome, Edge and Brave History databases (including downloads), Preferences, extension manifests; Firefox places, downloads and extensions |
| `threat_scan` | YARA and IOC scan with neutralised copies of matches (without the GUI) |
| `thor_lite` | THOR Lite, if licensed and placed in `tools` |
| `file_listing` | Every file on C: with timestamps (slow) |
| `iis` * (IIS servers) | IIS and HTTPERR logs, applicationHost.config, hashes of web scripts |
| `exchange` * (Exchange) | HttpProxy and ECP logs, hashes of OWA/ECP scripts |
| `domain_controller` * (DCs) | AD users and computers, privileged group members, KRBTGT password age, trusts, GPOs, SYSVOL policies and scripts |
| `ntds` (DCs, sensitive) | NTDS.dit via `ntdsutil` IFM |
| `adfs` * (AD FS) | Properties, certificates, relying parties, claims providers |
| `memory` | RAM image with winpmem |
| `kape` | KAPE KapeTriage ($MFT, $J, $LogFile, anything locked) |

### Linux

| Category | Contents |
|---|---|
| `system` * | Kernel, distribution, uptime, time, disks, mounts, packages, kernel modules, dmesg |
| `volatile` * | Process tree; start times; **binary hashes for every process, including deleted executables**; process environments (LD_PRELOAD); sockets with processes; network, routes, neighbours, iptables and nftables; deleted-but-open files; open files; logins and login history |
| `logs` * | All of `/var/log` (up to 1 GB per file), `/run/log/journal`, the journal as text |
| `user_activity` * | Shell and tool histories, users' SSH keys and known_hosts, sshd configuration |
| `persistence` * | cron and at, systemd units and timers, init scripts, rc.local, shell start-up files, ld.so.preload, PAM configuration and module hashes, udev and module loading, sudoers, autostart |
| `accounts` * | passwd, group, shadow, gshadow, login.defs, hosts, resolver configuration |
| `integrity` * | Package verification (`rpm -Va` / `debsums` / `dpkg --verify`), SUID/SGID files, system files changed in the last N days, temp folder listings and hashes, small files from temp folders |
| `web` * | nginx, Apache and Tomcat configuration; hashes of web scripts |
| `containers` * (Docker) | Containers, images, networks, `docker inspect` |
| `user_files` *, `browsers` * | As on Windows: xdg origin; Chrome, Chromium, Edge, Brave, Firefox (including snap) |
| `threat_scan`, `thor_lite`, `timeline`, `memory` (AVML), `uac` | Optional |

### macOS

| Category | Contents |
|---|---|
| `system` * | Version, hardware, SIP, Gatekeeper, FileVault status, installed applications, install history |
| `volatile` * | Processes, open network files, connections, ARP, routes, interfaces, DNS configuration, logins |
| `unified_logs` * | `log collect` archive for the last N days; `/private/var/log`, `/Library/Logs` |
| `persistence` * | Launch agents and daemons, loaded jobs, background items (`sfltool dumpbtm`), cron and periodic, configuration profiles, kernel and system extensions, shell start-up files |
| `user_activity` * | Shell histories and sessions, quarantine events database, TCC databases, SSH keys and configuration |
| `user_files` *, `browsers` * | Quarantine and where-from origin; Safari, Chrome, Edge, Brave, Firefox |
| `threat_scan`, `thor_lite`, `fsevents` | Optional |

> On macOS, give Terminal **Full Disk Access** (System Settings → Privacy &
> Security) before collecting. Otherwise TCC, Safari and some logs are
> blocked even for root.

ESXi, vCenter and network devices are covered in sections 7–9, cloud in
section 10.

---

## 14. Customising profiles, rules and tools

### 14.1 Add or change what is collected

Profiles are YAML. To change one in the field without rebuilding, copy it
from `internal/profile/profiles/` into a folder, edit it, and pass
`--profiles-dir <folder>`. A file with the same `id` replaces the built-in
profile; a new `id` adds a profile.

```yaml
id: windows-extra
name: Client-specific Windows items
kind: host                 # host | network | cloud
match: [windows]           # fingerprint tags
categories:
  - id: vpn_client
    name: VPN client logs
    description: Logs of the client's VPN software
    default: true
    requires_admin: true
    items:
      - id: logs
        name: VPN logs
        type: files
        recursive: true
        max_size_mb: 200
        paths: ['C:\ProgramData\ExampleVPN\Logs']
      - id: status
        name: VPN status
        type: command
        shell: powershell          # cmd | powershell | sh | none | pwsh
        cmd: Get-Service *vpn* | Format-List *
        timeout: 120
```

| Item type | Does |
|---|---|
| `command` | Runs `cmd` and saves its output (`out:` sets the file name) |
| `files` | Copies `paths` (wildcards; folders are walked when `recursive: true`) |
| `tool` | Runs the first match of `tool:` from the tools folder with `args` |
| `userfiles` | User-files inventory; copies suggested files |
| `scan` | YARA and IOC scan of `paths` (or the defaults); copies matches with `min_score` or more |
| `pwsh` | PowerShell snippet; in a profile with `runner: pwsh` all snippets share one session |

Placeholders in commands, paths and arguments:

| Placeholder | Becomes |
|---|---|
| `{out}` | The item's output folder |
| `{tools}` | The tools folder |
| `{days}`, `{start}`, `{end}` | The time window (`{start}` and `{end}` are dates) |
| `{hostname}` | The source's hostname |
| `{region}` | The current region, with `per_region: true` |
| `{var:image}` | A value the fingerprint found, e.g. a router's running image |

Other item keys: `requires_tags`, `requires_vars`, `local_only`,
`in_tool_dir`, `min_score`, `max_size_mb`, `timeout`.
Other category keys: `requires_tags`, `warning`, `requires_admin`, `default`.
Network profiles also take `session: interactive`, `setup:` (session-only
commands) and `pager:`.

Run `ircollect profiles --all --profiles-dir <folder>` to check that your file
loads. Unknown keys are rejected with an error that names the file.

### 14.2 Add YARA rules and indicators

- **YARA:** put `.yar` files (or folders of them) in `rules/yara/`. They are
  compiled together at scan time. Use `score` in rule metadata to set the
  severity; the default is 70.
- **Indicators:** add text files in `rules/iocs/`. The file name decides the
  type:

  | File | Line format |
  |---|---|
  | `hash-*.txt` | `<md5, sha1 or sha256>;<description>` |
  | `filename-*.txt` | `<regex>;<score>[;<false-positive regex>]` |
  | `c2-*.txt` | `<domain or IP>[;<description>]` |

  Lines starting with `#` are ignored. A listed C2 domain also matches its
  sub-domains.
- **Updating the bundled rules:** change the pinned versions at the top of
  `scripts/build-kit.sh`, delete the matching lines in
  `scripts/kit-sources.lock`, and rebuild. Review the new lock lines before
  committing them.

### 14.3 THOR Lite

Register with Nextron, download THOR Lite, and put it with its licence file
in `tools/thor-lite/`. The `thor_lite` categories then run it with HTML and
text output in the package. Check the command-line flags in the profiles
against your THOR version.

---

## 15. What ircollect changes on a machine

Collection should change as little as possible. Here is what it does change,
so you can record it:

| Change | When |
|---|---|
| Writes the package to the output folder (default: next to the binary) | Always. Run it from USB or a share to avoid writing to the evidence disk. |
| Creates and deletes a **Volume Shadow Copy** (Windows) | Only if a locked file is needed. Logged with its ID; `--no-shadow` prevents it. |
| Writes a temporary file list for YARA-X in the system temp folder | During a threat scan; deleted afterwards. |
| Saves registry hives and event logs (`reg save`, `wevtutil epl`) into the output folder | When those categories run. They read the live system; they don't modify it. |
| Creates `ntdsutil` IFM output | Only with `windows/ntds`. |
| Generates the macOS log archive | With `macos/unified_logs`. |
| Process execution entries in the target's own logs (Prefetch, 4688 events, shell history of the account used) | Always, as with any tool. Note your collection time so analysts can separate your activity from the attacker's. |
| Session-only settings on network devices (`terminal length 0`) | Remote collection. No configuration changes. |
| Last-access times of read files | Depending on the file system's settings. |

The GUI listens only on 127.0.0.1 and stops when you close it. Nothing stays
running after collection.

---

## 16. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| "server certificate pin mismatch" | Wrong pin, a different server, or interception. Get the pin again from the `ircollect serve` console. Don't use `--insecure` outside testing. |
| "server said 401 Unauthorized" | Wrong token. Check `ircollect.json` and the server's `--token`. |
| Connection refused / timeout to the case server | The server isn't running, the host firewall blocks the port, or the network is segmented. Collect with `--no-push` and use `ircollect push` later. |
| GUI: "Lost contact with the collector" | The console window was closed. Start it again; finished packages are still in the output folder. |
| Browser doesn't open | Copy the address printed in the console into a browser on the same machine. |
| Many `x` lines: "permission denied" / "Access is denied" | Not running as administrator or root. Use "Restart as administrator", or `sudo`. On macOS, also grant Full Disk Access. |
| Windows: "shadow copy … failed" | VSS service disabled or no space. Locked files (user hives, some logs) will fail; KAPE (raw NTFS) is the alternative. |
| `tool not found in …/tools` | The optional tool isn't in the kit. Expected if you didn't add it. |
| Threat scan: "YARA was not used" | `tools/yara-x/yr` or `rules/yara/` missing, or the YARA-X binary can't run (e.g. on ESXi). IOC checks still run. |
| Threat scan very slow | Hashing is limited by the disk. Narrow the folders; lower "Skip files larger than". |
| Thousands of notices | A broad filename rule. They're capped at 50 per rule; leave "Show notices" off. |
| ESXi: "Operation not permitted" running the binary | `execInstalledOnly` is on. Use `ircollect remote` over SSH. |
| Remote: "no POSIX shell and no interactive CLI" | The account lands in a restricted shell, or the device isn't supported. Try another account; check `ircollect profiles`; use `--profile`. |
| Remote: device not recognised (`unknown-network`) | Force a profile: `--profile cisco-ios`. |
| Remote: `show running-config` empty or denied | Not privileged. Use `--enable` or a privilege-15 account. |
| Remote: hangs at a command, then "no prompt after 120s" | The device printed an unusual prompt or pager. Recorded as a failed step; the rest continues. Report the device output so the profile can be adjusted. |
| Cloud: provider shows "not signed in" | Sign in with that provider's CLI first (`aws sso login`, `az login`, `gcloud auth login`). |
| Cloud M365: cmdlet not found | A different Microsoft-Extractor-Suite version. Compare `Get-Command -Module Microsoft-Extractor-Suite` with the profile and adjust it. |
| `verify` reports a hash mismatch | Treat as a custody incident. Don't analyse that package; re-collect if possible, and document it. |
| Antivirus deletes the kit or a package | Add an exclusion for the kit and output folders on collection machines, with the client's approval. Chosen and matched files are already neutralised. |

---

## 17. Command reference

```
ircollect                          GUI on a desktop, text menu otherwise
ircollect gui      [flags]         GUI in the local browser
ircollect collect  [flags]         Text menu or unattended collection of this machine
ircollect remote   --host H --user U [flags]
ircollect cloud    [--provider P] [flags]
ircollect serve    --store DIR --token T [--listen :8443] [--hosts h1,h2] [--max-gb N]
                   [--plan plan.yaml] [--expect hosts.txt] [--require-host-tokens] [--host-token-days N]
ircollect push     <package.zip | package.zip.age>... [flags]
ircollect verify   [--identity lab.txt] <store folder | package.zip | package.zip.age>...
ircollect keygen   [--out lab-identity.txt]
ircollect decrypt  --identity lab.txt <package.zip.age>...
ircollect fleet    [flags]         Fleet status from the case server
ircollect revoke   --store DIR <source-id> [--reason R]
ircollect decode   <file.ircq> <output file>
ircollect acquire  list | disk --device D [--format raw|e01] [--split-gb N] [--verify] | memory | pcap [--iface I] [--duration 10m] [--max-mb 2048]
ircollect mulder-prep --out DIR [--identity lab.txt] [--decode] [--copy] [--briefing F] [--questions F] [--force] <store|zip|acquisition folder>...
ircollect fingerprint [--json]     How this machine is identified and which categories apply
ircollect profiles [--all] [--profiles-dir DIR]
ircollect version
```

**Flags shared by collect, gui, remote, cloud and push:**

| Flag | Meaning |
|---|---|
| `--case` | Case ID |
| `--operator` | Your name |
| `--server`, `--token`, `--pin` | Case server |
| `--insecure` | Accept any server certificate (testing only) |
| `--out` | Output folder (default `ircollect-output` next to the binary) |
| `--tools` | Tools folder (default `tools` next to the binary) |
| `--rules` | Rules folder (default `rules` next to the binary) |
| `--profiles-dir` | Extra or replacement profiles |
| `--config` | Settings file (default `ircollect.json` next to the binary) |
| `--days` | Time window (default 90; the GUI uses 30) |
| `--no-push` | Don't upload |
| `--keep` | Keep the unzipped folder |
| `--defaults`, `--all`, `--only`, `--skip`, `--profile`, `--yes` | Selection without the menu (ignored by the GUI and `push`) |
| `--encrypt-to` | Lab public key(s) to seal packages to (or `encrypt_to` in the settings file) |
| `--ntp HOST`, `--trusted-time T` | Clock check against NTP, or a time read from a trusted clock (RFC 3339) |
| `--since T` | Incremental: `last`, a duration (`72h`) or RFC 3339 time |
| `--fleet` | Take the plan from the case server and report progress to its dashboard |

**Command-specific flags:**

| Command | Flags |
|---|---|
| `collect` | `--no-shadow` |
| `gui` | `--listen` (loopback only), `--ui-token`, `--no-browser` |
| `remote` | `--host`, `--port`, `--user`, `--key`, `--enable`, `--host-key` |
| `cloud` | `--provider`, `--tenant`, `--app-id`, `--cert-thumbprint`, `--aws-profile`, `--kube-context`, `--okta-org` |

**Environment variables:**

| Variable | Meaning |
|---|---|
| `IRCOLLECT_SSH_PASSWORD` | Remote SSH password (instead of the prompt) |
| `IRCOLLECT_ENABLE_PASSWORD` | Cisco enable password |
| `IRCOLLECT_TOKEN` | Case server token for `serve` |
| `OKTA_API_TOKEN` | Okta API token for `cloud --provider okta` (read at run time, never stored) |

**Exit codes:** 0 success, 1 error, 2 usage error. `verify` returns 1 when
it finds problems.

---

## 18. Known limits

| Area | Limit |
|---|---|
| Testing | Windows (including the legacy build on Windows 7/2008 R2), real ESXi and vCenter, and real network devices other than a simulated Cisco IOS XE have not been tested yet. Arista, Aruba CX, NetScaler and MikroTik profiles are written from documentation. Run each kit once in a lab before a case. |
| Windows versions | Normal kits: Windows 10 / Server 2016 or later. Legacy kits (Go 1.20): Windows 7 SP1, 8.1, Server 2008 R2, 2012, 2012 R2. |
| Raw NTFS | Reads NTFS volumes only (not ReFS or BitLocker-locked volumes that are not unlocked). |
| Network devices | Command output only; no file copies. Device-side logs are limited to what the device keeps. |
| YARA-X | Linux builds are static (static-pie) and need no libraries: checked offline on Alpine (musl) and CentOS 6 (glibc 2.12). Not yet run on ESXi. The Windows build needs Windows 10+; old Windows and 32-bit fall back to indicator scanning. |
| Clock | ircollect measures and records clock error but never sets the clock; corrections are applied in the lab. |
| Encrypted packages | The case server cannot check sealed packages' contents; the lab does, with the identity. A lost identity means lost evidence. |
| Windows on ARM | Uses the x64 YARA-X engine under emulation. |
| Filename indicators | Patterns that use regex features Go doesn't support (e.g. look-ahead) are skipped and counted. In the bundled set (signature-base, commit 44e4129) all 3,849 load. |
| Notices | At most 50 listed per rule (all counted). |
| User-files limits | 20,000 files per folder, 6 levels, 5,000 per directory; caches and package folders skipped. |
| Encryption | Without `encrypt_to`, packages are protected in transit (pinned TLS) only. Set it to seal them at rest ([21.2](#212-encrypted-packages)). |
| THOR Lite | Not bundled (licence). Its flags in the profiles must be checked against your version. |
| M365 | Cmdlet names follow Microsoft-Extractor-Suite and may change between versions. |

---

## 19. Full captures: disk images, memory, packets

Triage packages hold logs and artifacts. When you need everything (deleted
files, unallocated space, injected code, raw traffic), take a full capture.
Captures are written as plain files in their own folder next to the
packages:

```
ircollect-output/
  ACME-2026-014_FIN-WS-042_src-7a1c…_20261128T101533Z.zip              triage package
  ACME-2026-014_FIN-WS-042_src-7a1c…_20261128T104210Z_acq-disk/        full capture
    disk-PhysicalDrive0.dd          (or .001, .002, … when split)
    acquisition.json                source fingerprint, hashes, tool, timings, unreadable ranges
    acquisition.json.sha256
```

They carry the same source ID as the package. They are **not uploaded** to
the case server, because they are too large. Carry them on an encrypted
drive and check them in the lab with `ircollect verify <folder>`.

### 19.1 List what can be captured

```
sudo ./ircollect acquire list
```

Shows the disks (with the system disk marked), whether a memory tool is
available, and the capture interfaces.

### 19.2 Disk image

```
sudo ./ircollect acquire disk --device /dev/sda --out /mnt/evidence-drive
ircollect.exe acquire disk --device \\.\PhysicalDrive1 --split-gb 4 --verify --out E:\evidence
```

| How | Detail |
|---|---|
| Engine | Native raw (dd) imager built into ircollect; no third-party tool |
| Hashes | MD5 and SHA-256 of the whole image, plus SHA-256 of each part |
| Bad sectors | A failing read is retried sector by sector; unreadable sectors are zero-filled and their offsets listed in `acquisition.json` |
| `--split-gb N` | Parts of N GB (`.001`, `.002`, …): use 4 for FAT32 drives |
| `--format e01` | EWF-E01 instead of raw: compressed, `.E01`/`.E02` segments, hashes stored inside (see [21.10](#2110-e01-disk-images)) |
| `--verify` | Re-reads the written image and compares hashes (E01: decodes every chunk) |
| Space check | Refuses to start if the output drive has less free space than the disk |

Write the image to a **different** drive from the one being imaged.

| Platform | Device names | Notes |
|---|---|---|
| Windows | `\\.\PhysicalDriveN` | Run as administrator |
| Linux | `/dev/sda`, `/dev/nvme0n1`, `/dev/dm-N` | Run as root |
| macOS | `/dev/rdiskN` | Internal Apple SSDs are hardware-encrypted, so a raw image is ciphertext. Prefer logical collection. |
| ESXi | `/vmfs/devices/disks/naa.*` | Imaging a datastore disk copies every VM on it |

### 19.3 Memory

```
sudo ./ircollect acquire memory
```

| Platform | Tool (bundled in the kit) | Output |
|---|---|---|
| Windows x64 | WinPmem (`winpmem_mini_x64_rc2.exe`, Apache-2.0) | `memory.raw` |
| Linux x64 / ARM | AVML v0.21.0 (MIT, static build) | `memory.lime` (LiME; Volatility 3 reads it) |
| macOS | none | No supported free tool for current macOS |
| Windows on ARM | none | No ARM build of WinPmem |
| ESXi | none | For a VM, take a snapshot with memory and collect the `.vmem` / `.vmsn` files |

The output folder needs free space at least equal to the installed RAM.
Capture memory **first**, before other collection changes it.

### 19.4 Packet capture

```
sudo ./ircollect acquire pcap --iface any --duration 30m --max-mb 4096
```

Uses the operating system's own capture tool; nothing is installed.

| Platform | Tool | Output | Notes |
|---|---|---|---|
| Windows 10 2004+ | `pktmon` | `capture.pcapng` (+ `.etl`) | Captures all adapters. The size limit is circular, so the newest traffic is kept. |
| Linux | `tcpdump` | `capture.pcap` | If tcpdump isn't installed, capture on a tap or SPAN port instead |
| macOS | `tcpdump` | `capture.pcap` | Default: the interface of the default route |
| ESXi | `pktcap-uw` | `capture.pcap` | `vmk0` (management) by default, or a `vmnic` uplink |

The capture stops at whichever comes first: the duration, the size limit, or
**Stop**.

---

## 20. Analysing with Mulder

[Mulder](https://github.com/calebevans/mulder) is an autonomous investigation
agent: 1st place in the SANS Find Evil! 2026 hackathon. ircollect prepares
verified evidence for it and adds Mulder tools for triage-style evidence. Full
details: `integrations/mulder/README.md` in the source.

1. **In the lab, verify the evidence:** `ircollect verify /evidence/ACME-2026-014`.
2. **Build the Mulder evidence folder:**
   ```
   ircollect mulder-prep --out /cases/ACME/mulder-evidence \
       --questions questions.txt /evidence/ACME-2026-014 /drives/ACME-acquisitions
   ```
   - It verifies everything again and stops if anything changed.
   - It lays out one folder per system: `evtx/`, `registry/`, `output/`,
     `fs/`, `browser/`, `quarantine/`, `disk/`, `memory/`, `network/`.
   - It writes `MULDER.md` (the briefing Mulder reads), `ircollect-index.json`
     (every file traced to its verified package), `RUN-MULDER.txt` and
     `litellm-local.yaml`.
3. **Install the extension into Mulder once:**
   `integrations/mulder/install.sh <mulder checkout>`, then rebuild Mulder.
4. **Run Mulder** as described in `RUN-MULDER.txt`: with the Anthropic API,
   or with local GLM / DeepSeek through `--proxy-config litellm-local.yaml`.
5. **Check every finding before it goes into a report.** For each cited
   path, `ircollect_custody` (inside Mulder) or `ircollect-index.json` gives
   the system, the package, the original path, and whether the file still
   matches the recorded hash.

> `quarantine/` holds restored, possibly malicious files. Keep the evidence
> folder inside an isolated analysis environment.

---

## 21. Field operations: sites, security products and old systems

This chapter covers what 0.4 added for real engagements: a site of 50–100
machines, EDR in the way, Windows 7 servers nobody can patch, clocks nobody
set, and packages that must stay confidential.

### 21.1 Clock trust

Every timeline depends on the collector's clock. ircollect measures it before
collecting and records the result in the manifest (`clock` field), so the lab
can correct times later even if nobody fixes the clock on the day.

| Method | How | When to use |
|---|---|---|
| Case server | Automatic when a server is configured | Always, if the server's own clock is set (run it with NTP) |
| NTP | `--ntp pool.ntp.org` (or a site NTP server); GUI: **Check with NTP** | When the site has NTP or internet |
| Trusted time | `--trusted-time 2026-11-29T14:05:00+05:30`; GUI: type the time from a phone or radio clock and press **Record** | Offline sites |
| Device (SSH) | Automatic for SSH collections: the device's `date -u` against the collector | ESXi, Linux, appliances |

A difference of **2 minutes or more** prints `!!! CLOCK WARNING` (GUI: a red
banner on the machine and run steps) with the correction to apply, for example
*add +612 s to this machine's timestamps*.

ircollect never changes the system clock: that would alter evidence and the
logs you are about to collect. The correction is applied in the lab instead.
`mulder-prep` writes `clock-corrections.json` and a **Clock corrections**
section in `MULDER.md`, using the best measurement for each source (NTP, then
trusted time, then the case server, with device offsets added). The Mulder
extension reports the offset in `ircollect_sources` and in indexed text
headers.

### 21.2 Encrypted packages

Packages can be sealed so that only the lab can open them. The field kit, the
case server and anyone who copies the USB drive see ciphertext only.

```
# once, in the lab (keep the identity file off field kits)
ircollect keygen --out lab-identity.txt
#   prints a public key: age1....

# field: put the public key in ircollect.json
"encrypt_to": ["age1..."]          or   --encrypt-to age1...

# lab
ircollect verify --identity lab-identity.txt ircollect-store
ircollect decrypt --identity lab-identity.txt <package.zip.age>
ircollect mulder-prep --identity lab-identity.txt --out ev ircollect-store
```

| Item | Detail |
|---|---|
| Format | [age](https://age-encryption.org) (X25519, ChaCha20-Poly1305) via `filippo.io/age` |
| Files | `<package>.zip.age`, a `.meta.json` sidecar (case, source, host, both hashes; no evidence) and `.sha256` of the ciphertext |
| Plaintext | Written only to the output folder while the package is built, then deleted (kept with `--keep`) |
| Several keys | List more than one public key to let two labs (or a backup key) open the packages |
| Server | Stores and hashes sealed packages but cannot check their contents; the ledger marks them `sealed` |
| Lab checks | `verify --identity` decrypts to a temporary folder, checks the plaintext hash against the sealed record, then every artifact |

Losing the lab identity means losing the evidence. Back it up offline.

### 21.3 Per-host upload tokens

With a shared case token, anyone holding the kit can upload anything as
anyone. Per-host tokens limit the damage of a lost kit.

1. The collector checks in with the case token and asks for a host token
   (`/api/enroll`). The server signs one bound to that machine's source ID,
   valid for 30 days (`serve --host-token-days N`).
2. The upload uses the host token. The server refuses a package whose source
   ID differs from the token's.
3. Start the server with `--require-host-tokens` to refuse uploads made with
   the bare case token.
4. Block a machine (lost laptop, suspicious uploads):
   `ircollect revoke --store ircollect-store <source-id> --reason "kit lost"`.
   Its tokens stop working immediately and it cannot enrol again.

Old servers without enrolment are handled: the collector prints a note and
uses the case token.

### 21.4 Fleet mode (50–100 machines)

```
# case server, with a plan and the list of machines in scope
ircollect serve --store store --token T --plan plan.yaml --expect hosts.txt --require-host-tokens

# plan.yaml
days: 14
only: [windows/system, windows/volatile, windows/eventlogs, windows/persistence, windows/ntfs_metadata]
skip: [windows/browsers]
note: "Phase 1 triage"

# hosts.txt (one per line: name[,ip])
DC01,10.0.0.5
FS01
WKS-0042,10.0.3.42
```

Each machine runs the same command (from GPO, PsExec, SSH or by hand):

```
ircollect.exe collect --fleet --config \\fileserver\ir$\ircollect.json --since last
```

`--fleet` fetches the plan, runs it without questions, and reports
*collecting → uploading → done* (or *failed* with the reason) to the server.

Watch progress:

- **Dashboard:** `https://<server>:8443/dashboard` (any user name, the case
  token as password; refreshes every 15 s). Rows: done, in progress, failed,
  and **expected but not seen** from `hosts.txt`.
- **Command line:** `ircollect fleet --config ircollect.json`.

Deployment snippets:

```
# PsExec, from an admin host (cmd.exe; the kit on a read-only share)
for /f "tokens=1 delims=," %h in (hosts.txt) do start "" /b psexec \\%h -s -accepteula \\fs01\ir$\ircollect.exe collect --fleet --config \\fs01\ir$\ircollect.json

# GPO: Computer Configuration > Preferences > Scheduled Tasks > Immediate Task (At least Windows 7)
#   run as NT AUTHORITY\SYSTEM: \\fs01\ir$\ircollect.exe collect --fleet --config \\fs01\ir$\ircollect.json

# Linux / ESXi over SSH
while read h; do ssh -n root@$h 'cd /tmp/ir && ./ircollect collect --fleet --config ircollect.json' & done < linux-hosts.txt; wait
```

Machine accounts (SYSTEM) need read access to the share. Give the share no
write access: packages go to the case server, not back to the share.

### 21.5 Incremental collection

A second pass on the same machines only needs what changed.

| `--since` value | Meaning |
|---|---|
| `last` | Ask the case server when this machine's newest package was collected |
| `72h`, `336h` (Go durations: `h`, `m`, `s`) | Relative to now |
| `2026-11-20T00:00:00Z` | A fixed time |

Effects: log folders marked `incremental` in the profiles (`/var/log`,
`winevt\Logs`, ESXi and vCenter logs, macOS logs) skip files not modified
since then; the key event logs are exported with a `TimeCreated` filter; the
Linux journal is queried from that time; Okta's System Log starts there.
Configuration, persistence, accounts and running state are always collected
in full, because "unchanged" can't be decided for them. The manifest notes how
many files were skipped.

### 21.6 Old Windows (7, 8.1, Server 2008 R2, 2012 R2)

Go dropped Windows 7/8 after Go 1.20, so the normal build won't start there.
The kits now include:

| Kit | Use for |
|---|---|
| `ircollect-kit-windows-legacy-amd64` | Windows 7 SP1, 8.1, Server 2008 R2, 2012, 2012 R2 (64-bit) |
| `ircollect-kit-windows-legacy-386` | The same, 32-bit (no YARA-X: indicator scanning only) |

They are built with Go 1.20.14 and older pinned libraries (`go.legacy.mod`,
`-tags legacy`). The build script needs that toolchain:
`go install golang.org/dl/go1.20.14@latest && go1.20.14 download`. The whole
test suite passes under it.

What changes on an old machine:

| Situation | Handling |
|---|---|
| PowerShell 2 (Windows 7 / 2008 R2 default) | Fingerprint uses WMI and plain output (no CIM, no JSON). Tagged `ps2`: processes, services, profiles, WMI subscriptions and AV products use `Get-WmiObject` versions |
| PowerShell before 5.1 | Tagged `ps-legacy`: process hashes use .NET SHA-256 (no `Get-FileHash`); local users come from WMI and ADSI (no `Get-LocalUser`) |
| NT 6.1 and older | Tagged `windows-legacy`: `netstat -ano` instead of `Get-NetTCPConnection`; no Defender cmdlets (registry-based Defender/SCEP/Security Essentials settings and exclusions are read on every version); no `fsutil usn readjournal` (the raw `$J` copy covers it) |
| PowerShell missing or blocked | Fingerprint falls back to `wmic`, `reg`, `net session` and `sc query` |
| No `Get-Disk` | Disk listing uses `wmic diskdrive` |
| Only Internet Explorer | The legacy build opens the text menu by default; `ircollect gui` still works if a modern browser is installed |

Not yet tested on real Windows 7/2008 R2 machines. Run the legacy kit on a lab
VM of each version first. YARA-X's Windows build targets Windows 10 and later
and will probably not start on Windows 7; the scan then falls back to hash,
filename and C2 indicators.

### 21.7 Locked NTFS files without KAPE or shadow copies

ircollect reads NTFS directly from the volume (`\\.\C:`) with the go-ntfs
parser (Velocidex, Apache-2.0). The new `windows/ntfs_metadata` category
(default on, needs administrator) copies `$MFT`, `$Extend\$UsnJrnl:$J`
(sparse head skipped), `$LogFile`, `$Secure:$SDS` and `$Boot`. Locked files in
other categories are read the same way first, with a shadow copy as the
fallback; artifacts read this way are marked `via_raw_ntfs` in the manifest.
The user-files inventory reads the MFT too when running as administrator,
which is much faster than walking folders.

### 21.8 EDR and antivirus

Each kit now contains `EDR-ALLOWLIST.md` and `EDR-ALLOWLIST.csv`: SHA-256,
size and signer of every executable in the kit, what each one is for, the
behaviour EDR will see (raw disk reads, hive copies, encoded PowerShell,
shadow copies, a kernel driver for memory capture) and where hash and signer
allow rules go in Defender for Endpoint, CrowdStrike and SentinelOne. Send it
to the client's security team before the visit, and allow by hash or signer,
not by folder.

**Code signing.** A signed collector is easier to allow and survives kit
rebuilds. `scripts/build-kit.sh` signs when you provide a certificate:

| Platform | Variables | Tool |
|---|---|---|
| Windows | `SIGN_PFX`, `SIGN_PFX_PASS`, optional `SIGN_TS` (timestamp URL) | `osslsigncode` (`brew install osslsigncode`), Authenticode SHA-256 with an RFC 3161 timestamp |
| macOS | `APPLE_SIGN_ID` ("Developer ID Application: …"), optional `NOTARY_PROFILE` | `codesign` with hardened runtime; `notarytool` submits the kit zip |

Without these variables the kits are unsigned and the allowlist says so. A
public code-signing certificate (OV or EV) comes from a CA such as DigiCert,
Sectigo or GlobalSign; since 2023 the private key must live on a hardware
token or cloud HSM, so `osslsigncode` needs the matching PKCS#11 engine or the
CA's signing service. Only ircollect itself is signed; bundled third-party
tools keep their own signatures (WinPmem is signed by Velocidex; YARA-X is
unsigned), so allow those by hash.

### 21.9 KAPE

KAPE is not free for this kind of work. Kroll offers it free only for
non-commercial use; using it on client networks or in paid engagements needs
a **KAPE Enterprise** licence (annual). Get it from Kroll's KAPE page
(kroll.com, search "KAPE Enterprise"), or ask Kroll whether your
organisation already holds one. Read the licence for its terms on copying
KAPE onto client systems and USB kits; this guide could not confirm them.

Once you have a licensed copy:

```
KAPE_DIR=~/Tools/KAPE scripts/build-kit.sh
```

The Windows kits get `tools/KAPE/` and `LICENSES/KAPE-NOTICE.txt`, and the
`windows/kape` category runs it. Keep kits with KAPE out of git and out of
the hands of anyone your licence doesn't cover. Since 0.4, raw NTFS reading
(21.7) covers `$MFT`, `$J` and locked files without KAPE; KAPE remains useful
for its target and module library.

### 21.10 E01 disk images

```
ircollect acquire disk --device \\.\PhysicalDrive1 --format e01 --verify --out E:\evidence
```

| Item | Detail |
|---|---|
| Format | EWF-E01 (EnCase 6-style layout; libewf reports it as "linen 5"), read by EnCase, FTK, X-Ways, Autopsy, `ewfmount` |
| Compression | zlib per 32 KiB chunk; chunks that don't compress are stored raw with a checksum |
| Segments | `.E01`, `.E02` … of 2 GB by default; `--split-gb N` changes it |
| Hashes | MD5 and SHA-1 stored inside the image; SHA-256 of the media and of every segment in `acquisition.json` |
| `--verify` | Decodes every chunk and checks every section checksum and the stored MD5 against the media hash |
| Checked with | libewf's `ewfverify`, `ewfinfo` and `ewfexport` in the test suite (byte-identical export) |
| Stopped early | The volume section is rewritten so the partial image still opens |

The GUI has the same choice (E01 is the default there).

### 21.11 More platforms

| Platform | How | Detection |
|---|---|---|
| Arista EOS | `remote`, show commands plus read-only `bash` inspection of flash, extensions and `/persist` | `show version` |
| HPE Aruba Networking AOS-CX | `remote`, show commands | `show version` |
| NetScaler ADC / Gateway | `remote`, show commands plus `shell` listings and hashes of known web-shell paths, tails of `bash.log`, `ns.log` and the HTTP logs | `show ns version` / `show version` |
| MikroTik RouterOS | `remote` (log in as `user+ct`), print and export commands; RouterOS's pager is answered with "dump" | `/system resource print` |
| Kubernetes | `cloud --provider kubernetes [--kube-context C]`: workloads, RBAC, webhooks, events, secret *metadata* only, optional kube-system logs | current kubectl context; the source ID comes from the kube-system namespace UID |
| Okta | `cloud --provider okta --okta-org https://<org>.okta.com` with `OKTA_API_TOKEN` set: System Log, users, admins, API tokens, apps, IdPs, policies, zones, hooks | `/api/v1/users/me` |

The four network profiles were written from vendor documentation and are not
yet tested on real devices; check the first collection on each. Kubernetes was
tested against a k3s cluster. Okta was tested against a simulated API
(pagination, rate limits, token handling). The Okta token is read from the
environment at run time and never written to the package.

Not covered: Ivanti Connect Secure has no shell; use Ivanti's Integrity
Checker Tool and export the logs from its admin console. Google Workspace is
not included yet.

### 21.12 Remote file timestamps

Files copied over SSH (ESXi, Linux, appliances) now keep their original
modification time and size in the manifest (`orig_mtime`). Listing uses
`find -printf` where GNU find exists and falls back to `stat` (GNU, BusyBox
and BSD forms) or `date -r` elsewhere. Tested on Alpine (BusyBox) and Debian.
