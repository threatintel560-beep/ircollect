package gui

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"ircollect/internal/acquire"
	"ircollect/internal/model"
)

type acqView struct {
	Dir      string   `json:"dir"`
	Type     string   `json:"type"`
	Target   string   `json:"target"`
	Size     int64    `json:"size"`
	SHA256   string   `json:"sha256"`
	MD5      string   `json:"md5,omitempty"`
	Complete bool     `json:"complete"`
	Error    string   `json:"error,omitempty"`
	Notes    []string `json:"notes,omitempty"`
}

func (a *App) refreshDisks() {
	d, err := acquire.ListDisks()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.disks = d
	a.disksErr = ""
	if err != nil {
		a.disksErr = err.Error()
	}
}

// acquireState is called with a.mu held.
func (a *App) acquireState() map[string]any {
	bin, _, why := acquire.MemoryTool(a.opt.Tools)
	// The output folder may not exist yet: measure the nearest existing parent.
	dir := a.opt.Out
	for {
		if _, err := os.Stat(dir); err == nil || filepath.Dir(dir) == dir {
			break
		}
		dir = filepath.Dir(dir)
	}
	free, _ := acquire.FreeBytes(dir)
	return map[string]any{"disks": a.disks, "disks_error": a.disksErr, "memory_tool": bin, "memory_unavailable": why,
		"interfaces": acquire.Interfaces(), "default_iface": acquire.DefaultInterface(), "results": a.acqs,
		"out": a.opt.Out, "free_bytes": free}
}

func (a *App) apiAcquireRefresh(w http.ResponseWriter, r *http.Request) (any, error) {
	a.refreshDisks()
	return map[string]bool{"ok": true}, nil
}

func (a *App) acqSession() (*acquire.Session, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.opt.Case == "" {
		return nil, errors.New("set a case ID first (step 1)")
	}
	if err := os.MkdirAll(a.opt.Out, 0o700); err != nil {
		return nil, err
	}
	return &acquire.Session{Source: a.fp, Case: a.opt.Case, Operator: a.opt.Operator, OutRoot: a.opt.Out, ToolsDir: a.opt.Tools,
		Clock: append([]model.ClockCheck(nil), a.clock...), Progress: func(m string) { a.logf("acquire: %s", m) }}, nil
}

func (a *App) record(res *acquire.Result) {
	if res == nil || len(res.Record.Items) == 0 {
		return
	}
	it := res.Record.Items[0]
	a.mu.Lock()
	a.acqs = append(a.acqs, acqView{Dir: res.Dir, Type: it.Type, Target: it.Target, Size: it.Size, SHA256: it.SHA256, MD5: it.MD5,
		Complete: it.Complete, Error: it.Error, Notes: it.Notes})
	a.mu.Unlock()
}

func (a *App) apiAcquireDisk(w http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Device  string `json:"device"`
		SplitGB int64  `json:"split_gb"`
		Verify  bool   `json:"verify"`
		Format  string `json:"format"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	a.mu.Lock()
	var disk *acquire.Disk
	for i := range a.disks {
		if a.disks[i].Path == in.Device {
			disk = &a.disks[i]
		}
	}
	a.mu.Unlock()
	if disk == nil {
		return nil, errors.New("choose a disk from the list") // never image an arbitrary path from the browser
	}
	s, err := a.acqSession()
	if err != nil {
		return nil, err
	}
	d := *disk
	return map[string]bool{"started": true}, a.startJob("disk image", func(ctx context.Context) error {
		a.logf("acquire: imaging %s (%s, %d bytes)", d.Path, d.Model, d.Size)
		res, err := s.ImageDisk(ctx, acquire.DiskOptions{Device: d.Path, Size: d.Size, SplitBytes: in.SplitGB << 30, Verify: in.Verify,
			Format: in.Format, Compress: true})
		a.record(res)
		return err
	})
}

func (a *App) apiAcquireMemory(w http.ResponseWriter, r *http.Request) (any, error) {
	s, err := a.acqSession()
	if err != nil {
		return nil, err
	}
	if bin, _, why := acquire.MemoryTool(a.opt.Tools); bin == "" {
		return nil, errors.New(why)
	}
	return map[string]bool{"started": true}, a.startJob("memory capture", func(ctx context.Context) error {
		res, err := s.CaptureMemory(ctx)
		a.record(res)
		return err
	})
}

func (a *App) apiAcquirePcap(w http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Iface   string `json:"iface"`
		Minutes int    `json:"minutes"`
		MaxMB   int64  `json:"max_mb"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	ok := false
	for _, i := range acquire.Interfaces() {
		ok = ok || i == in.Iface
	}
	if !ok {
		return nil, errors.New("choose an interface from the list")
	}
	if in.Minutes <= 0 || in.Minutes > 24*60 {
		return nil, errors.New("duration must be between 1 minute and 24 hours")
	}
	s, err := a.acqSession()
	if err != nil {
		return nil, err
	}
	return map[string]bool{"started": true}, a.startJob("packet capture", func(ctx context.Context) error {
		res, err := s.CapturePackets(ctx, acquire.PcapOptions{Interface: in.Iface, Duration: time.Duration(in.Minutes) * time.Minute, MaxMB: in.MaxMB})
		a.record(res)
		return err
	})
}
