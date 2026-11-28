package acquire

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"ircollect/internal/model"
)

// Interfaces lists capture interfaces. "any" is offered where the capture
// tool supports all interfaces at once.
func Interfaces() []string {
	var out []string
	switch {
	case runtime.GOOS == "windows":
		return []string{"all"} // pktmon captures every adapter
	case isESXi():
		if b, err := exec.Command("esxcli", "network", "ip", "interface", "list").Output(); err == nil {
			for _, m := range regexp.MustCompile(`(?m)^(vmk\d+)$`).FindAllStringSubmatch(string(b), -1) {
				out = append(out, m[1])
			}
		}
		if b, err := exec.Command("esxcli", "network", "nic", "list").Output(); err == nil {
			for _, m := range regexp.MustCompile(`(?m)^(vmnic\d+)\s`).FindAllStringSubmatch(string(b), -1) {
				out = append(out, m[1])
			}
		}
		return out
	case runtime.GOOS == "linux":
		out = append(out, "any")
	}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp != 0 && i.Flags&net.FlagLoopback == 0 {
			out = append(out, i.Name)
		}
	}
	return out
}

// DefaultInterface picks a sensible default.
func DefaultInterface() string {
	switch {
	case runtime.GOOS == "windows":
		return "all"
	case isESXi():
		return "vmk0"
	case runtime.GOOS == "linux":
		return "any"
	case runtime.GOOS == "darwin":
		if b, err := exec.Command("route", "-n", "get", "default").Output(); err == nil {
			if m := regexp.MustCompile(`interface:\s*(\S+)`).FindSubmatch(b); m != nil {
				return string(m[1])
			}
		}
		return "en0"
	}
	return ""
}

// PcapOptions configures a capture.
type PcapOptions struct {
	Interface string
	Duration  time.Duration
	MaxMB     int64
}

// CapturePackets records traffic with the operating system's own tool, so
// nothing has to be installed: pktmon (Windows 10 2004+), tcpdump (Linux,
// macOS) or pktcap-uw (ESXi).
func (s *Session) CapturePackets(ctx context.Context, o PcapOptions) (*Result, error) {
	if o.Duration <= 0 {
		o.Duration = 10 * time.Minute
	}
	if o.MaxMB <= 0 {
		o.MaxMB = 2048
	}
	if o.Interface == "" {
		o.Interface = DefaultInterface()
	}
	dir, err := s.newDir("pcap")
	if err != nil {
		return nil, err
	}
	item := model.AcqItem{Type: "pcap", Target: o.Interface, Started: time.Now().UTC()}
	item.Notes = append(item.Notes, fmt.Sprintf("planned duration %s, size limit %d MB", o.Duration, o.MaxMB))
	var runErr error
	var outName string
	if runtime.GOOS == "windows" {
		outName, runErr = s.pktmon(ctx, dir, o, &item)
	} else {
		outName, runErr = s.unixCapture(ctx, dir, o, &item)
	}
	item.Ended = time.Now().UTC()
	if outName != "" {
		if fi, err := os.Stat(filepath.Join(dir, outName)); err == nil && fi.Size() > 0 {
			f := fileRecord(dir, outName)
			item.Files = append([]model.AcqFile{f}, item.Files...)
			item.Size, item.SHA256 = f.Size, f.SHA256
		}
	}
	item.Complete = runErr == nil && item.SHA256 != ""
	if runErr != nil {
		item.Error = runErr.Error()
	}
	res, err := s.finish(dir, item)
	if err != nil {
		return nil, err
	}
	if !item.Complete {
		if runErr == nil {
			runErr = errors.New("no packets were written")
		}
		return res, runErr
	}
	s.progress("packet capture finished: %d MB, sha256 %s", item.Size>>20, item.SHA256)
	return res, nil
}

func (s *Session) unixCapture(ctx context.Context, dir string, o PcapOptions, item *model.AcqItem) (string, error) {
	outName := "capture.pcap"
	out := filepath.Join(dir, outName)
	var bin string
	var args []string
	if isESXi() {
		bin = "pktcap-uw"
		flag := "--vmk"
		if strings.HasPrefix(o.Interface, "vmnic") {
			flag = "--uplink"
		}
		args = []string{flag, o.Interface, "-o", out}
	} else {
		p, err := exec.LookPath("tcpdump")
		if err != nil {
			return "", errors.New("tcpdump is not installed on this machine; capture on a network tap or SPAN port instead")
		}
		bin = p
		args = []string{"-i", o.Interface, "-s", "0", "-U", "-n", "-w", out}
	}
	item.Tool = filepath.Base(bin)
	item.Command = bin + " " + strings.Join(args, " ")
	cmd := exec.Command(bin, args...)
	logf, _ := os.Create(filepath.Join(dir, "tool-output.txt"))
	if logf != nil {
		cmd.Stdout, cmd.Stderr = logf, logf
		defer logf.Close()
	}
	if err := cmd.Start(); err != nil {
		return "", err
	}
	s.progress("capturing packets on %s for up to %s ...", o.Interface, o.Duration)
	stopped := watchCapture(ctx, s, out, o)
	cmd.Process.Signal(os.Interrupt)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		cmd.Process.Kill()
		<-done
	}
	item.Notes = append(item.Notes, "stopped: "+stopped)
	return outName, nil
}

// watchCapture waits for the duration, the size limit or cancellation.
func watchCapture(ctx context.Context, s *Session, file string, o PcapOptions) string {
	deadline := time.Now().Add(o.Duration)
	t := time.NewTicker(time.Second)
	defer t.Stop()
	last := time.Now()
	for {
		select {
		case <-ctx.Done():
			return "cancelled by operator"
		case <-t.C:
			if fi, err := os.Stat(file); err == nil && fi.Size() >= o.MaxMB<<20 {
				return "size limit reached"
			}
			if time.Now().After(deadline) {
				return "duration reached"
			}
			if time.Since(last) > 15*time.Second {
				last = time.Now()
				if fi, err := os.Stat(file); err == nil {
					s.progress("pcap: %d MB, %s left", fi.Size()>>20, time.Until(deadline).Round(time.Second))
				}
			}
		}
	}
}

func (s *Session) pktmon(ctx context.Context, dir string, o PcapOptions, item *model.AcqItem) (string, error) {
	etl := filepath.Join(dir, "capture.etl")
	item.Tool = "pktmon (built into Windows)"
	exec.Command("pktmon", "stop").Run() // a previous session would block ours
	start := []string{"start", "--capture", "--pkt-size", "0", "--file-name", etl, "--file-size", fmt.Sprint(o.MaxMB)}
	item.Command = "pktmon " + strings.Join(start, " ")
	if b, err := exec.Command("pktmon", start...).CombinedOutput(); err != nil {
		return "", fmt.Errorf("pktmon start: %v: %s", err, strings.TrimSpace(string(b)))
	}
	s.progress("capturing packets on all adapters for up to %s ...", o.Duration)
	stopped := watchCapture(ctx, s, etl, o)
	exec.Command("pktmon", "stop").Run()
	item.Notes = append(item.Notes, "stopped: "+stopped, "pktmon keeps at most --file-size MB (circular): the newest traffic is kept")
	out := filepath.Join(dir, "capture.pcapng")
	if b, err := exec.Command("pktmon", "etl2pcap", etl, "--out", out).CombinedOutput(); err != nil {
		item.Notes = append(item.Notes, "etl2pcap failed (needs Windows 10 2004 or later); the .etl file is kept: "+strings.TrimSpace(string(b)))
		return "capture.etl", nil
	}
	item.Files = append(item.Files, fileRecord(dir, "capture.etl"))
	return "capture.pcapng", nil
}
