// Package model holds the types shared by fingerprinting, collection,
// packaging and transport.
package model

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"time"
)

// Version of the collector, stamped into every manifest.
var Version = "0.4.0-collector+mulder"

// Source kinds.
const (
	KindHost    = "host"
	KindNetwork = "network"
	KindCloud   = "cloud"
)

// Fingerprint identifies the thing evidence is collected from: a host, a
// network device or a cloud tenant. SourceID is the stable identifier every
// artifact is tied to.
type Fingerprint struct {
	SourceID     string            `json:"source_id"`
	Kind         string            `json:"kind"`
	Platform     string            `json:"platform"`
	Hostname     string            `json:"hostname"`
	FQDN         string            `json:"fqdn,omitempty"`
	Domain       string            `json:"domain,omitempty"`
	OS           string            `json:"os,omitempty"`
	OSVersion    string            `json:"os_version,omitempty"`
	Arch         string            `json:"arch,omitempty"`
	Vendor       string            `json:"vendor,omitempty"`
	Model        string            `json:"model,omitempty"`
	Serial       string            `json:"serial,omitempty"`
	HardwareUUID string            `json:"hardware_uuid,omitempty"`
	MachineGUID  string            `json:"machine_guid,omitempty"`
	MachineID    string            `json:"machine_id,omitempty"`
	IPs          []string          `json:"ips,omitempty"`
	MACs         []string          `json:"macs,omitempty"`
	Tags         []string          `json:"tags"`
	IsAdmin      bool              `json:"is_admin"`
	Timezone     string            `json:"timezone,omitempty"`
	TimeAtScan   time.Time         `json:"time_at_scan"`
	Vars         map[string]string `json:"vars,omitempty"`
	Extra        map[string]string `json:"extra,omitempty"`
}

// HasTag reports whether the fingerprint carries tag t.
func (f *Fingerprint) HasTag(t string) bool {
	for _, x := range f.Tags {
		if x == t {
			return true
		}
	}
	return false
}

// AddTag adds t once.
func (f *Fingerprint) AddTag(t string) {
	if t != "" && !f.HasTag(t) {
		f.Tags = append(f.Tags, t)
	}
}

// SetVar records a template variable, e.g. the running image path of a router.
func (f *Fingerprint) SetVar(k, v string) {
	if v == "" {
		return
	}
	if f.Vars == nil {
		f.Vars = map[string]string{}
	}
	f.Vars[k] = v
}

// ComputeSourceID derives a stable ID from hardware and OS identifiers, so the
// same machine gets the same ID on every run, even if its IP changes.
// Cloud sources set SourceID themselves (e.g. "aws-123456789012").
func (f *Fingerprint) ComputeSourceID() {
	if f.SourceID != "" {
		return
	}
	var parts []string
	for _, p := range []string{f.HardwareUUID, f.Serial, f.MachineGUID, f.MachineID} {
		p = strings.ToLower(strings.TrimSpace(p))
		if p != "" && !isJunkID(p) {
			parts = append(parts, p)
		}
	}
	if len(parts) == 0 {
		macs := append([]string(nil), f.MACs...)
		sort.Strings(macs)
		parts = append(parts, strings.ToLower(f.Hostname))
		parts = append(parts, macs...)
		if f.Extra == nil {
			f.Extra = map[string]string{}
		}
		f.Extra["source_id_basis"] = "hostname+macs (no hardware identifiers found)"
	}
	sum := sha256.Sum256([]byte(f.Platform + "|" + strings.Join(parts, "|")))
	f.SourceID = "src-" + hex.EncodeToString(sum[:])[:16]
}

// isJunkID filters placeholder values that many vendors ship in firmware.
func isJunkID(s string) bool {
	switch s {
	case "none", "n/a", "na", "default string", "to be filled by o.e.m.", "system serial number",
		"0", "00000000-0000-0000-0000-000000000000", "ffffffff-ffff-ffff-ffff-ffffffffffff",
		"03000200-0400-0500-0006-000700080009", "not specified", "unknown", "0123456789":
		return true
	}
	return false
}

// Action records one collection step, successful or not.
type Action struct {
	Category   string    `json:"category"`
	Item       string    `json:"item"`
	Name       string    `json:"name"`
	Type       string    `json:"type"`
	Command    string    `json:"command,omitempty"`
	Started    time.Time `json:"started"`
	Ended      time.Time `json:"ended"`
	ExitCode   int       `json:"exit_code"`
	Error      string    `json:"error,omitempty"`
	Skipped    bool      `json:"skipped,omitempty"`
	SkipReason string    `json:"skip_reason,omitempty"`
}

// Artifact is one file inside the package.
type Artifact struct {
	Path        string     `json:"path"`
	SourceID    string     `json:"source_id"`
	Category    string     `json:"category"`
	Item        string     `json:"item"`
	Size        int64      `json:"size"`
	SHA256      string     `json:"sha256"`
	OrigPath    string     `json:"orig_path,omitempty"`
	OrigModTime *time.Time `json:"orig_mtime,omitempty"`
	OrigSize    int64      `json:"orig_size,omitempty"`
	ViaShadow   bool       `json:"via_shadow_copy,omitempty"`
	ViaRawNTFS  bool       `json:"via_raw_ntfs,omitempty"`
	Truncated   bool       `json:"truncated,omitempty"`
	// Encoding is set when a possibly-malicious file was stored neutralised
	// (e.g. "xor:ircollect") so antivirus does not quarantine the package.
	// SHA256 is of the stored bytes; OrigSHA256 is of the original file.
	Encoding   string `json:"encoding,omitempty"`
	OrigSHA256 string `json:"orig_sha256,omitempty"`
	Reason     string `json:"reason,omitempty"` // why the operator included it
}

// ClockCheck records how far the source's clock was from a trusted
// reference when collecting. Evidence timestamps are never altered: add
// OffsetSeconds to the source's local timestamps to get reference time.
type ClockCheck struct {
	Method        string    `json:"method"` // case-server | ntp | manual
	Reference     string    `json:"reference"`
	MeasuredAt    time.Time `json:"measured_at"`
	LocalTime     string    `json:"local_time"`
	ReferenceTime string    `json:"reference_time"`
	OffsetSeconds float64   `json:"offset_seconds"`
	RTTMillis     int64     `json:"rtt_ms,omitempty"`
	Warning       string    `json:"warning,omitempty"`
}

// FindingSummary counts threat-scan results in a package.
type FindingSummary struct {
	Alerts   int `json:"alerts"`
	Warnings int `json:"warnings"`
	Notices  int `json:"notices"`
	C2Hits   int `json:"c2_hits"`
}

// Manifest is written to manifest.json at the top of every package.
type Manifest struct {
	Schema      string          `json:"schema"`
	ToolVersion string          `json:"tool_version"`
	ToolSHA256  string          `json:"tool_sha256,omitempty"`
	Case        string          `json:"case"`
	Operator    string          `json:"operator"`
	Mode        string          `json:"mode"`
	Package     string          `json:"package"`
	Source      *Fingerprint    `json:"source"`
	Profiles    []string        `json:"profiles"`
	Categories  []string        `json:"categories"`
	Started     time.Time       `json:"started"`
	Ended       time.Time       `json:"ended"`
	CollectorTZ string          `json:"collector_timezone"`
	Actions     []Action        `json:"actions"`
	Artifacts   []Artifact      `json:"artifacts"`
	Findings    *FindingSummary `json:"findings,omitempty"`
	Clock       []ClockCheck    `json:"clock,omitempty"`
	Notes       []string        `json:"notes,omitempty"`
}

// ManifestSchema identifies the manifest format.
const ManifestSchema = "ircollect/manifest/v1"

// AcquisitionSchema identifies an acquisition record.
const AcquisitionSchema = "ircollect/acquisition/v1"

// Acquisition describes a large capture (disk image, memory dump, packet
// capture). These are too big for a zip package, so they are written as
// plain files in their own folder with acquisition.json beside them, tied to
// the same source ID as the triage package.
type Acquisition struct {
	Schema      string       `json:"schema"`
	ToolVersion string       `json:"tool_version"`
	ToolSHA256  string       `json:"tool_sha256,omitempty"`
	Case        string       `json:"case"`
	Operator    string       `json:"operator"`
	Source      *Fingerprint `json:"source"`
	Items       []AcqItem    `json:"items"`
	Clock       []ClockCheck `json:"clock,omitempty"`
}

// AcqItem is one acquired object.
type AcqItem struct {
	Type       string     `json:"type"` // disk | memory | pcap
	Target     string     `json:"target"`
	Files      []AcqFile  `json:"files"`
	Size       int64      `json:"size"`
	SHA256     string     `json:"sha256,omitempty"` // of the whole image (all parts in order)
	MD5        string     `json:"md5,omitempty"`
	Tool       string     `json:"tool"`
	ToolSHA256 string     `json:"tool_sha256,omitempty"`
	Command    string     `json:"command,omitempty"`
	Started    time.Time  `json:"started"`
	Ended      time.Time  `json:"ended"`
	Complete   bool       `json:"complete"`
	Error      string     `json:"error,omitempty"`
	BadRanges  []ByteSpan `json:"unreadable_ranges,omitempty"` // zero-filled in the image
	Notes      []string   `json:"notes,omitempty"`
}

// AcqFile is one file of an acquisition (an image may be split).
type AcqFile struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// ByteSpan is a byte range in a source device.
type ByteSpan struct {
	Offset int64 `json:"offset"`
	Length int64 `json:"length"`
}

// LedgerEntry is one line in the server's tamper-evident receipt ledger.
type LedgerEntry struct {
	Seq        int64     `json:"seq"`
	ReceivedAt time.Time `json:"received_at"`
	RemoteAddr string    `json:"remote_addr"`
	Case       string    `json:"case"`
	SourceID   string    `json:"source_id"`
	Hostname   string    `json:"hostname"`
	Platform   string    `json:"platform,omitempty"`
	Package    string    `json:"package"`
	StoredAs   string    `json:"stored_as"`
	Size       int64     `json:"size"`
	SHA256     string    `json:"sha256"`
	ClientTime string    `json:"client_time,omitempty"`
	ClockSkew  string    `json:"clock_skew,omitempty"`
	Sealed     bool      `json:"sealed,omitempty"`
	TokenKind  string    `json:"token_kind,omitempty"`
	Collected  string    `json:"collected,omitempty"`
	Warnings   []string  `json:"warnings,omitempty"`
	PrevHash   string    `json:"prev_hash"`
	Hash       string    `json:"hash"`
}
