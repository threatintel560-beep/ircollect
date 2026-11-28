# Drawbacks of the Collector Approach

> **Status (2026-11-28): addressed in ircollect 0.2.0.** User-delivered files
> with download origin, browser history, the VHDMP and SmartScreen logs, an
> on-host YARA and IOC scan, a C2 sweep of collected evidence, and
> neutralised storage of possibly malicious files are implemented. They are
> chosen by the operator in the GUI. The lab-side file-analysis lane (layer 4)
> is still design only. See README.md.

## The gap

YARA (stage 4) only scans files the collector actually copied. Sigma only sees
events that made it into the logs. A social-engineering payload sitting in a
user's `Downloads` folder can slip past both.

## What the collector does today

| Platform | What happens to files in user folders | Effect |
|---|---|---|
| Windows | `suspicious_files` hashes executables and scripts under `C:\Users` (`.exe .dll .ps1 .js .hta .lnk .msi` and similar), but **doesn't copy them** | Hash only, so YARA has nothing to scan. Hash lookups only catch known payloads, and social-engineering payloads are often built per target. |
| Windows | `.iso .img .vhdx .zip .rar .7z .one .docm .xlsm .doc .xls .pdf .chm .url .msc .cpl .xll .svg` aren't on the list at all | Today's most common lures (ISO containers, OneNote, macro documents, `.msc` files, archives) aren't even hashed |
| Linux | Copies small files from `/tmp`, `/var/tmp`, `/dev/shm` only | `/home/*/Downloads` is ignored |
| macOS | Collects the quarantine database (download source URLs) but no files | `.dmg`, `.pkg` and `.app` downloads are missed |
| All | **Browser history and download records aren't collected** | The best record of "user downloaded X from Y" is missing entirely |

Fleet rarity doesn't save you either. Everything in someone's `Downloads`
folder is naturally unique to them, so "rare" means nothing there.

## The fix has four layers

### 1. Collect where the user actually received files

Add a "user-delivered files" category:

- **Where to look:**
  - `Downloads`, `Desktop`, `Documents`
  - Outlook's attachment cache (`INetCache\Content.Outlook`)
  - Teams and Slack download folders
  - `%TEMP%`, mounted ISO contents
- **What to copy:** risky file types, created or modified within `--days`,
  under a size cap (e.g. 50 MB).
- **For everything else:** record name, size, timestamps and hash, so nothing
  goes unseen and personal documents stay out of the evidence unless needed.
- **On Windows, also copy each file's Mark-of-the-Web stream**
  (`Zone.Identifier`). It records the URL the file was downloaded from and the
  referring page, which ties the file to the phishing link even after the email
  is deleted.

### 2. Collect what proves download and execution, even if the file is gone

Attackers and users delete payloads, but traces stay:

| Question | Evidence | Collected today? |
|---|---|---|
| Was it downloaded, and from where? | Browser history and download tables (Chrome, Edge, Firefox, Safari), Mark-of-the-Web, macOS quarantine database | Only the quarantine database: **add browser data** |
| Was an ISO or VHD opened? | `Microsoft-Windows-VHDMP-Operational` event log, LNK files and jump lists | LNK and jump lists yes: **add the VHDMP log** |
| Was it run? | Prefetch, Amcache, ShimCache, BAM, UserAssist (in user registry hives) | Yes |
| What did it do next? | Sysmon process and file creation events, Defender and SmartScreen logs | Sysmon and Defender yes: **add SmartScreen** |

So even if `invoice.iso` is gone from `Downloads`, the pipeline can still
show: Edge downloaded it from `evil-domain[.]com`, it was mounted,
`invoice.lnk` launched `rundll32` with a DLL, and Prefetch confirms the DLL
ran.

### 3. Optional: scan on the host with YARA at collection time

Add a `yara_scan` category that runs a bundled scanner over the user and temp
folders with your rule set: YARA-X, or THOR Lite / Loki, which add Sigma and
IOC checks. Only files that match are copied, so the package stays small and
a payload outside the collection scope can still be caught. It's off by
default, like memory capture, because it takes CPU time and needs the scanner
in `tools/`.

### 4. Add a file-analysis lane in the lab

Collected files currently have no stage of their own. In stage 3, add a lane
next to the log parsers:

1. Identify the real file type (not just the extension).
2. Unpack containers: ISO, VHD, ZIP, OneNote. Payloads are usually inside.
3. Static analysis:
   - YARA over the unpacked contents
   - capa to describe capabilities ("injects code", "downloads files")
   - signature checks
   - macro extraction with oletools
4. Optionally, detonate in your own sandbox (CAPE or Joe Sandbox on your
   hardware).
5. Feed the results into the candidate queue, carrying the file's source ID
   and hash like any other evidence. The triage model then reads capa and
   sandbox output instead of raw binaries, which LLMs handle well.

The investigator then joins both sides: the file-analysis verdict plus the log
trail (download → mount → execution → network connection) for the same source
ID.

## Changes to make

- **Collector:**
  - add the user-delivered-files category with Mark-of-the-Web streams
  - add browser history and download databases for all three operating systems
  - add the VHDMP and SmartScreen event logs
  - add the optional YARA scan category
- **Flowchart and walkthrough:** add the file-analysis lane to stage 3, and
  show it feeding stage 4.
