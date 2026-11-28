package acquire

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"ircollect/internal/model"
)

// MemoryTool returns the bundled memory acquisition tool for this OS and
// architecture, the output file name it should write, and why memory capture
// is unavailable when it is.
func MemoryTool(toolsDir string) (bin, outName, why string) {
	var cands []string
	switch runtime.GOOS + "/" + runtime.GOARCH {
	case "windows/amd64":
		cands = []string{"winpmem/winpmem_mini_x64_rc2.exe", "winpmem/winpmem*.exe", "winpmem*.exe"}
		outName = "memory.raw" // raw physical memory; Volatility and Mulder read it directly
	case "linux/amd64":
		cands = []string{"avml/avml", "avml"}
		outName = "memory.lime" // LiME format; Volatility reads it
	case "linux/arm64":
		cands = []string{"avml/avml-aarch64", "avml/avml"}
		outName = "memory.lime"
	case "darwin/amd64", "darwin/arm64":
		return "", "", "macOS has no supported free memory acquisition tool for current versions (SIP and Apple silicon block it)"
	case "windows/arm64":
		return "", "", "no Windows-on-ARM build of WinPmem exists; capture memory with a hypervisor snapshot if this is a VM"
	default:
		return "", "", "memory capture is not supported on " + runtime.GOOS + "/" + runtime.GOARCH
	}
	if isESXi() {
		return "", "", "ESXi host memory cannot be captured from the shell; for a VM, take a snapshot with memory and collect the .vmem/.vmsn files"
	}
	for _, c := range cands {
		m, _ := filepath.Glob(filepath.Join(toolsDir, filepath.FromSlash(c)))
		for _, p := range m {
			if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
				return p, outName, ""
			}
		}
	}
	return "", outName, "memory tool not found in " + toolsDir + " (expected " + cands[0] + ")"
}

func isESXi() bool {
	out, err := exec.Command("uname", "-s").Output()
	return err == nil && strings.TrimSpace(string(out)) == "VMkernel"
}

// CaptureMemory runs the bundled tool to write a full memory image.
func (s *Session) CaptureMemory(ctx context.Context) (*Result, error) {
	bin, outName, why := MemoryTool(s.ToolsDir)
	if bin == "" {
		return nil, errors.New(why)
	}
	dir, err := s.newDir("memory")
	if err != nil {
		return nil, err
	}
	item := model.AcqItem{Type: "memory", Target: "physical memory", Tool: filepath.Base(bin), Started: time.Now().UTC()}
	item.ToolSHA256, _ = hashFile(bin)
	out := filepath.Join(dir, outName)
	if runtime.GOOS != "windows" {
		os.Chmod(bin, 0o755)
	}
	cmd := exec.CommandContext(ctx, bin, out)
	item.Command = bin + " " + out
	logf, _ := os.Create(filepath.Join(dir, "tool-output.txt"))
	if logf != nil {
		cmd.Stdout, cmd.Stderr = logf, logf
		defer logf.Close()
	}
	s.progress("capturing memory with %s (this can take several minutes) ...", item.Tool)
	done := make(chan error, 1)
	go func() { done <- cmd.Run() }()
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	var runErr error
wait:
	for {
		select {
		case runErr = <-done:
			break wait
		case <-t.C:
			if fi, err := os.Stat(out); err == nil {
				s.progress("memory: %d MB written", fi.Size()>>20)
			}
		}
	}
	item.Ended = time.Now().UTC()
	if fi, err := os.Stat(out); err == nil && fi.Size() > 0 {
		f := fileRecord(dir, outName)
		item.Files = []model.AcqFile{f}
		item.Size, item.SHA256 = f.Size, f.SHA256
	}
	item.Complete = runErr == nil && len(item.Files) == 1
	if runErr != nil {
		item.Error = runErr.Error()
	}
	if logf != nil {
		logf.Sync()
		item.Files = append(item.Files, fileRecord(dir, "tool-output.txt"))
	}
	res, err := s.finish(dir, item)
	if err != nil {
		return nil, err
	}
	if !item.Complete {
		return res, fmt.Errorf("memory capture failed: %s (see tool-output.txt)", item.Error)
	}
	s.progress("memory image finished: %d MB, sha256 %s", item.Size>>20, item.SHA256)
	return res, nil
}
