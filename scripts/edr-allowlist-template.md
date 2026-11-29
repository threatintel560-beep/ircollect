# EDR / antivirus allowlist: ircollect @VERSION@ (@PLATFORM@)

Give this file to whoever runs the site's antivirus or EDR **before** you collect.
An IR collector behaves like the attacks it investigates: it reads registry hives,
raw disk, event logs and memory. Without an allowlist the EDR may block it, quarantine
the kit, or (worse) kill it halfway and leave you with a partial collection that looks
complete. `EDR-ALLOWLIST.csv` has the same table in a form most consoles can import.

## What to allow

1. **Allow by hash.** Use the SHA-256 values below, not folder paths. A path exclusion
   (for example `C:\IR\*`) lets anything an attacker drops in that folder run unseen;
   a hash allows exactly these files and nothing else. Every kit rebuild changes the
   collector's hash, so update the allowlist with each new kit.
2. **Allow by signer, if the collector is signed.** If the Signer column shows your
   organisation's certificate, a certificate allow rule survives kit rebuilds.
   Unsigned builds can only be allowed by hash.
3. **Use monitor/detect-only for the collection window**, not a full exclusion, where
   the product supports it. You still want telemetry of what the collector did.
4. **Remove the rules when the job is done.** Note the change ticket in the case file.

## Where it goes (menu names change between console versions)

| Product | Hash allow | Signer allow | Notes |
|---|---|---|---|
| Microsoft Defender for Endpoint | Indicators → File hash → action *Allow* | Indicators → Certificates (upload the signing certificate's .cer) | Standalone Defender / Security Essentials / SCEP on old Windows: add a *process* exclusion for the collector path on the day only; these products have no hash allow. |
| CrowdStrike Falcon | IOC management → add SHA-256 → action *Allow* | n/a (use hash) | If the sensor still blocks, a Sensor Visibility or IOA exclusion scoped to the collector's image file name and the host group is the next step. |
| SentinelOne | Exclusions → Hash | Exclusions → Certificate | Path exclusions in *Interoperability* mode are a last resort. |
| Sophos / Trend / ESET / others | Hash or "allowed application" by SHA-256 | Usually available | Check the vendor's documentation. |

## Behaviour that looks suspicious and is expected

| Behaviour | Why the collector does it | Which feature |
|---|---|---|
| Reads `\\.\C:` (raw volume) | Copies `$MFT`, `$J`, `$LogFile` and locked files without a shadow copy | `ntfs_metadata`, locked files |
| Creates and deletes a Volume Shadow Copy | Fallback for locked files if raw reading fails | locked files (`--no-shadow` turns it off) |
| Copies SAM, SECURITY, SYSTEM, NTUSER.DAT hives | Registry evidence: persistence, accounts, execution | `registry` |
| Starts `powershell.exe -EncodedCommand` | Runs fixed, read-only collection scripts (encoding avoids quoting bugs) | most Windows categories |
| Starts many short-lived system tools (`wevtutil`, `netstat`, `schtasks`, `tasklist`, `driverquery`, `cmdkey`, `whoami`) | Each one records one piece of system state | `volatile`, `persistence`, `eventlogs` |
| Reads every running process's executable and hashes it | Process hashes and signatures | `process_hashes` |
| Opens many files quickly and scans them | YARA-X and indicator scanning | `threat_scan` |
| Writes `.ircq` files that are not valid executables | Suspicious files are stored XOR-neutralised so they cannot run | user files, scan hits |
| Loads a kernel driver (WinPmem) | Physical memory acquisition | `ircollect acquire memory` only |
| Starts `pktmon` / `tcpdump` | Packet capture | `ircollect acquire pcap` only |
| Outbound HTTPS to the case server | Upload of the evidence package and fleet check-ins | when a server is configured |
| Listens on 127.0.0.1 (random port) | The browser GUI | `ircollect gui` only |

The collector does **not** inject into other processes, open the LSASS process,
change security settings or persist after it exits. Two caveats: a physical memory
image (`acquire memory`) contains all RAM, including LSASS's credential material, so
treat memory images as secrets; and WinPmem registers its driver as a temporary
kernel service for the duration of the capture.
