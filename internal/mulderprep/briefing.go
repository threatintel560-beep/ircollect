package mulderprep

import (
	"archive/zip"
	"bufio"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"ircollect/internal/scan"
)

// collectFacts pulls notable, already-verified facts from a package for the
// briefing: threat-scan alerts and warnings, C2 hits, and downloaded files.
func (e *exporter) collectFacts(src *SourceEntry, byName map[string]*zip.File) {
	readLines := func(name string, fn func([]byte)) {
		f := byName[name]
		if f == nil {
			return
		}
		rc, err := f.Open()
		if err != nil {
			return
		}
		defer rc.Close()
		sc := bufio.NewScanner(rc)
		sc.Buffer(make([]byte, 1<<20), 16<<20)
		for sc.Scan() {
			fn(sc.Bytes())
		}
	}
	var findings []scan.Finding
	add := func(b []byte) {
		var f scan.Finding
		if json.Unmarshal(b, &f) == nil && f.Score >= 60 {
			findings = append(findings, f)
		}
	}
	readLines("artifacts/_scan/findings.jsonl", add)
	for name := range byName {
		if strings.HasSuffix(name, "/findings.jsonl") && strings.Contains(name, "threat_scan") {
			readLines(name, add)
		}
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].Score > findings[j].Score })
	for i, f := range findings {
		if i >= 15 {
			e.facts[src.SourceID] = append(e.facts[src.SourceID], fmt.Sprintf("... and %d more scan matches (see ircollect/_scan/findings.jsonl)", len(findings)-15))
			break
		}
		line := fmt.Sprintf("Threat scan %s (score %d): `%s` matched %s", f.Level(), f.Score, f.Path, f.Rule)
		if f.Description != "" {
			line += " — " + f.Description
		}
		if f.Origin != nil && f.Origin.URL != "" {
			line += "; downloaded from " + f.Origin.URL
		}
		e.facts[src.SourceID] = append(e.facts[src.SourceID], line)
	}
	type c2 struct {
		Artifact  string `json:"artifact"`
		Indicator string `json:"indicator"`
		Count     int    `json:"count"`
		Context   string `json:"context"`
	}
	n := 0
	readLines("artifacts/_scan/c2-hits.jsonl", func(b []byte) {
		var h c2
		if json.Unmarshal(b, &h) == nil && n < 15 {
			n++
			e.facts[src.SourceID] = append(e.facts[src.SourceID], fmt.Sprintf("Known C2 indicator `%s` appears %d time(s) in %s, e.g. `%s`", h.Indicator, h.Count, h.Artifact, trim(h.Context, 160)))
		}
	})
	type uf struct {
		Path    string `json:"path"`
		Suggest bool   `json:"suggested"`
		Origin  struct {
			URL string `json:"url"`
		} `json:"origin"`
	}
	k := 0
	readLines("artifacts/_userfiles/inventory.jsonl", func(b []byte) {
		var u uf
		if json.Unmarshal(b, &u) == nil && u.Suggest && u.Origin.URL != "" && k < 10 {
			k++
			e.facts[src.SourceID] = append(e.facts[src.SourceID], fmt.Sprintf("Recently downloaded risky file `%s` from %s", u.Path, u.Origin.URL))
		}
	})
}

func trim(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func (e *exporter) briefing() string {
	var b strings.Builder
	b.WriteString("# Case Briefing\n\n")
	if strings.TrimSpace(e.o.Briefing) != "" {
		b.WriteString(strings.TrimSpace(e.o.Briefing) + "\n\n")
	}
	b.WriteString("## Background\n\nEvidence was collected with ircollect (agentless triage collector) and verified before this folder was built. ")
	b.WriteString("Every file here is listed in `ircollect-index.json` with the machine's source ID, the package it came from, its original path and its SHA-256. ")
	b.WriteString("Cite evidence by its path in this folder; the index ties it back to the verified chain of custody.\n\n")
	if len(e.idx.Integrity) > 0 {
		b.WriteString("**Integrity warning:** verification reported problems. Treat evidence from these items with caution:\n\n")
		for _, p := range e.idx.Integrity {
			b.WriteString("- " + p + "\n")
		}
		b.WriteString("\n")
	}
	b.WriteString("## Known Facts\n\n### Systems\n\n| Folder | Hostname | Platform | Roles | Addresses | Time zone | Clock offset | Collected (UTC) |\n|---|---|---|---|---|---|---|---|\n")
	for _, s := range e.idx.Sources {
		fp := s.Fingerprint
		var collected []string
		for _, p := range s.Packages {
			collected = append(collected, p.Collected.Format(time.RFC3339))
		}
		off := "not measured"
		if s.ClockBasis != "not measured" {
			off = fmt.Sprintf("%+.1f s", s.ClockOffsetSeconds)
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s %s %s | %s | %s | %s | %s | %s |\n", s.Folder, firstNonEmpty(fp.FQDN, fp.Hostname), fp.Platform, fp.OS, fp.OSVersion,
			strings.Join(fp.Tags, ", "), strings.Join(fp.IPs, ", "), fp.Timezone, off, strings.Join(collected, ", "))
	}
	b.WriteString("\n")
	var skewed []string
	for _, s := range e.idx.Sources {
		if s.ClockOffsetSeconds >= 60 || s.ClockOffsetSeconds <= -60 {
			skewed = append(skewed, fmt.Sprintf("- `%s`: clock off by %+.0f s (%s). **Add %+.0f seconds** to this system's timestamps before correlating with other systems.", s.Folder, s.ClockOffsetSeconds, s.ClockBasis, s.ClockOffsetSeconds))
		}
	}
	if len(skewed) > 0 {
		b.WriteString("### Clock corrections\n\nThese systems' clocks were wrong when collected. Their evidence is unchanged; apply the correction when building a timeline (also in `clock-corrections.json`):\n\n")
		b.WriteString(strings.Join(skewed, "\n") + "\n\n")
	}
	for _, s := range e.idx.Sources {
		facts := e.facts[s.SourceID]
		if len(facts) == 0 && len(s.Acquisitions) == 0 {
			continue
		}
		fmt.Fprintf(&b, "### %s\n\n", s.Folder)
		for _, a := range s.Acquisitions {
			fmt.Fprintf(&b, "- Full %s acquisition of %s (sha256 %s, complete: %v)\n", a.Type, a.Target, a.SHA256, a.Complete)
		}
		for _, f := range facts {
			b.WriteString("- " + f + "\n")
		}
		b.WriteString("\n")
	}
	b.WriteString("These scan results and C2 hits are leads from signature matching, not conclusions: confirm or refute them from the underlying evidence.\n\n")
	b.WriteString("## Investigation Questions\n\n")
	qs := strings.Split(strings.TrimSpace(e.o.Questions), "\n")
	if strings.TrimSpace(e.o.Questions) == "" {
		qs = []string{
			"How did the attacker gain initial access, and when?",
			"Which accounts, hosts, network devices and cloud identities were compromised?",
			"What persistence exists (services, tasks, Run keys, WMI, launch items, cron, web shells, device implants)?",
			"Was there lateral movement or credential theft, and along which path?",
			"What command-and-control infrastructure was used?",
			"Was data staged or exfiltrated?",
		}
	}
	for i, q := range qs {
		if q = strings.TrimSpace(q); q != "" {
			fmt.Fprintf(&b, "%d. %s\n", i+1, q)
		}
	}
	b.WriteString("\n## Supplementary Context: how this evidence is laid out\n\n")
	b.WriteString(`Each system has its own folder (` + "`<hostname>__<source-id>`" + `). Inside:

| Folder | Contents | How to analyse |
|---|---|---|
| ` + "`evtx/`" + ` | Windows event logs | Hayabusa / Chainsaw / EVTX tools |
| ` + "`registry/`, `registry/users/<user>/`" + ` | Loose registry hives (SYSTEM, SOFTWARE, SAM, SECURITY, Amcache, NTUSER.DAT, UsrClass.dat) | ` + "`index_ircollect_hives`" + ` (the disk-image registry parser does not apply) |
| ` + "`output/`" + ` | Output of live-response commands, network-device ` + "`show`" + ` commands, cloud API exports (JSON/CSV/text) | ` + "`index_ircollect_text`" + `, then ` + "`search`" + ` |
| ` + "`fs/`" + ` | Files copied from the system, under their original paths (logs, configs, Prefetch, SRUM, histories, web roots, cron, systemd units...) | ` + "`index_ircollect_text`" + ` for text; native tools for binary artifacts |
| ` + "`browser/<user>/<browser>/`" + ` | Browser history databases (including downloads) | SQLite / browser tools |
| ` + "`quarantine/`" + ` | Possibly malicious files the operator chose (user-delivered files, scan matches), restored to original bytes | YARA, capa, strings; never execute |
| ` + "`disk/`, `memory/`, `network/`" + ` | Full disk images (raw), memory dumps, packet captures | Sleuth Kit / Plaso, Volatility 3, Zeek / tshark |
| ` + "`ircollect/`" + ` | Manifests, fingerprints, collection logs, threat-scan findings, C2 hits, user-file inventory with download origins | ` + "`index_ircollect_findings`, `ircollect_sources`" + ` |

Most systems were collected live (triage), not imaged: expect logs and artifacts rather than a full file system, unless ` + "`disk/`" + ` is present.

## Constraints

- All ircollect timestamps (manifests, findings, collection logs) are UTC. Each system's local time zone is in the table above.
- Hidden files keep their names (e.g. ` + "`fs/root/.bash_history`" + `); use ` + "`index_ircollect_text`" + ` to index them.
`)
	return b.String()
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}
