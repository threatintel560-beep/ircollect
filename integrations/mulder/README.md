# ircollect + Mulder

[Mulder](https://github.com/calebevans/mulder) (1st place, SANS Find Evil!
2026) runs an autonomous, multi-phase investigation over a folder of
evidence. ircollect collects and verifies that evidence. This folder connects
the two.

```
ircollect (field)  ─►  case server  ─►  ircollect verify (lab)
                                              │
                         ircollect mulder-prep ▼
                    evidence folder + MULDER.md + ircollect-index.json
                                              │
                 Mulder + ircollect extension ▼
              report, IOCs, ATT&CK layer, audit log (cites folder paths)
                                              │
                          ircollect_custody   ▼
                 every cited file traced back to its verified package
```

## 1. Build the evidence folder

```
ircollect mulder-prep --out /cases/ACME-2026-014/mulder-evidence \
    /evidence/ACME-2026-014                # case server store (packages + ledger)
    /drives/ACME-acquisitions              # disk images, memory dumps, pcaps
```

| Option | Meaning |
|---|---|
| `--out` | A new, empty folder |
| `--decode` (default on) | Restore neutralised `.ircq` files into `quarantine/` |
| `--decode=false` | Keep neutralised files encoded instead |
| `--copy` | Copy disk images and memory dumps (default: hard-link, so a 500 GB image takes no extra space) |
| `--briefing FILE` | Your background notes, placed at the top of `MULDER.md` |
| `--questions FILE` | Investigation questions, one per line |
| `--force` | Export even if verification finds problems; they are listed in `MULDER.md` |
| `--case`, `--model` | Used in the generated `RUN-MULDER.txt` |
| `--identity FILE` | Lab identity (from `ircollect keygen`) to open sealed `.zip.age` packages; they are decrypted to a temporary folder, checked against the sealed record, and removed afterwards |

**Clock corrections.** Each source's measured clock offset (NTP, trusted time,
case server, plus the device's own offset for SSH collections) goes into
`clock-corrections.json`, the source table and a *Clock corrections* section
of `MULDER.md` when it is a minute or more. The extension's `ircollect_sources`
returns `clock_offset_seconds` and `clock_basis`, and `index_ircollect_text`
puts `clock_offset_s=` in the header of indexed text from that source, so the
model adds the offset before it correlates times across sources.

Everything is verified first: package hashes, every artifact against its
manifest, and every acquisition file. A problem stops the export unless
`--force` is given.

### Layout

One folder per system, named `<hostname>__<source-id>`:

| Folder | Contents | Mulder handling |
|---|---|---|
| `evtx/` | Event logs | Native: Hayabusa, Chainsaw, EVTX parser |
| `registry/`, `registry/users/<user>/` | Loose hives (SYSTEM, SOFTWARE, SAM, SECURITY, Amcache, NTUSER.DAT, UsrClass.dat) | `index_ircollect_hives` (extension) |
| `output/` | Live-response command output, network-device `show` output, cloud exports | `index_ircollect_text` (extension) |
| `fs/` | Copied files under their original paths (logs, configs, Prefetch, histories, web roots) | `index_ircollect_text`; native tools for binary artifacts; `fs/var/log` is also seen as a log folder |
| `browser/<user>/<browser>/` | History databases (Chrome's `History` renamed `History.sqlite`) | Native SQLite and browser tools |
| `quarantine/` | Restored user files and scan hits | YARA, capa, strings |
| `disk/`, `memory/`, `network/` | Raw images, memory dumps (`.raw`, or LiME renamed `.mem`), pcaps | Native: Sleuth Kit / Plaso, Volatility 3, Zeek |
| `ircollect/` | Manifests, fingerprints, collection logs, scan findings, C2 hits, user-file inventories | `index_ircollect_findings`, `ircollect_sources` |

Also in the folder root:

| File | Contents |
|---|---|
| `MULDER.md` | The investigator briefing Mulder reads. It holds the systems table, scan alerts, C2 hits, downloaded risky files, your questions, and the layout above. |
| `ircollect-index.json` | Every exported file with its source ID, package, original path, and exported and original SHA-256. |
| `RUN-MULDER.txt` | Exact commands to run Mulder (Anthropic API, or local models). |
| `litellm-local.yaml` | Routing for locally hosted GLM / DeepSeek on vLLM or SGLang. Check the model names and tool-call parsers against your deployment. |

## 2. Install the extension into Mulder

```
integrations/mulder/install.sh /path/to/mulder
cd /path/to/mulder && docker build -t mulder-ircollect .     # or: pipx install --force .
```

It copies `ircollect.py` into `src/mulder/server/tools/` and registers it. It
adds five tools:

| Tool | Roles | Does |
|---|---|---|
| `ircollect_sources` | catalog, planners, analysts, report | Lists systems, roles, acquisitions, scan counts and next steps |
| `index_ircollect_hives` | extract executor | Parses loose hives with Mulder's RECmd / RegRipper code (`registry.<hive>.<host>`, `registry.ntuser.<user>.<host>`) |
| `index_ircollect_text` | extract executor | Indexes text Mulder's catalog skips: JSON/CSV exports, hidden and extension-less files, UTF-16 output. One source per collected item (`ircollect.<host>.<category>.<item>`); every file is prefixed with its path, SHA-256 and original location. Binary files are skipped. |
| `index_ircollect_findings` | extract and cross executors | Indexes scan findings, C2 hits and user-file inventories |
| `ircollect_custody` | analysts, executors, report | For a cited path: system, package, original path, recorded hash, and whether the file still matches |

## 3. Run

Follow `RUN-MULDER.txt` in the evidence folder.

## Tests

```
# inside a Mulder checkout with the extension installed
pytest /path/to/ircollect/integrations/mulder/test_ircollect.py
IRCOLLECT_EVIDENCE=/path/to/mulder-evidence pytest .../test_ircollect.py   # also index a real export
```

Tested against Mulder commit 4aaa304 (2026-11-03):

- the extension's own tests pass, against a real CaseDB and Mulder's `search`
- Mulder's full test suite still passes with the extension installed (2,472
  passed). The 3 radare2 live-sandbox tests that fail here fail without the
  extension too.

## Limits

- **Hive parsing** needs RECmd (EZ Tools with .NET) or RegRipper inside Mulder's
  environment, as Mulder's own registry parser does. Without them,
  `index_ircollect_hives` reports `no_parser_installed` per hive.
- **Triage packages aren't disk images.** Mulder's disk-image tools (MFT,
  Shimcache from a mounted image) don't apply to them. ircollect's `windows/kape`
  category or a full disk image (`ircollect acquire disk`) gives Mulder the
  complete picture.
- **Model quality.** Mulder's benchmark found open-weight models well behind
  frontier models on exact answers. Measure GLM / DeepSeek on a labelled case
  (e.g. `~/find-evil-challenge`) before relying on them.
