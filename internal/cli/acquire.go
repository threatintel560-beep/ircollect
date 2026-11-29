package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"ircollect/internal/acquire"
	"ircollect/internal/clock"
	"ircollect/internal/fingerprint"
	"ircollect/internal/model"
	"ircollect/internal/transport"
)

const acquireUsage = `Usage:
  ircollect acquire list                         disks, memory tool and capture interfaces
  ircollect acquire disk --device D [--format raw|e01] [--split-gb N] [--verify]
  ircollect acquire memory
  ircollect acquire pcap [--iface I] [--duration 10m] [--max-mb 2048]
Output goes to a separate folder next to the packages, with acquisition.json.
`

func runAcquire(args []string) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		fmt.Print(acquireUsage)
		return errors.New("choose list, disk, memory or pcap")
	}
	what, args := args[0], args[1:]
	fs := newFlags("acquire " + what)
	var c common
	c.register(fs)
	device := fs.String("device", "", "disk to image (see 'ircollect acquire list')")
	splitGB := fs.Int64("split-gb", 0, "split the image into parts of this many GB (e.g. 4 for FAT32 drives); 0 = one .dd file")
	verify := fs.Bool("verify", false, "re-read the written image and compare hashes")
	format := fs.String("format", "raw", "disk image format: raw (.dd / .001) or e01 (EnCase/libewf, compressed, segments of --split-gb, default 2 GB)")
	iface := fs.String("iface", "", "capture interface (default: all/any or the default route)")
	dur := fs.Duration("duration", 10*time.Minute, "capture duration")
	maxMB := fs.Int64("max-mb", 2048, "stop the capture at this size")
	if err := fs.Parse(args); err != nil {
		return err
	}
	fp := fingerprint.Local()
	if what == "list" {
		c.noCaseCheck = true
		if err := c.finalize(fs); err != nil {
			return err
		}
		printFingerprint(fp)
		disks, err := acquire.ListDisks()
		fmt.Println("\n  Disks")
		if err != nil {
			fmt.Println("    could not list disks:", err)
		}
		for _, d := range disks {
			flags := ""
			if d.System {
				flags += " [system disk]"
			}
			if d.Removable {
				flags += " [removable]"
			}
			fmt.Printf("    %-26s %10s  %s%s\n", d.Path, humanSize(d.Size), d.Model, flags)
			if d.Note != "" {
				fmt.Printf("    %-26s %s\n", "", d.Note)
			}
		}
		bin, _, why := acquire.MemoryTool(c.cfg.Tools)
		fmt.Println("\n  Memory")
		if bin != "" {
			fmt.Println("    ready:", bin)
		} else {
			fmt.Println("    unavailable:", why)
		}
		fmt.Printf("\n  Capture interfaces  %s (default %s)\n", strings.Join(acquire.Interfaces(), ", "), acquire.DefaultInterface())
		return nil
	}
	if err := c.finalize(fs); err != nil {
		return err
	}
	if !fp.IsAdmin {
		fmt.Println("  ! Not running as administrator/root: acquisition will almost certainly fail.")
	}
	s := &acquire.Session{Source: fp, Case: c.cfg.Case, Operator: c.cfg.Operator, OutRoot: c.cfg.Out, ToolsDir: c.cfg.Tools,
		Progress: func(m string) { fmt.Println("  " + m) }}
	if c.cfg.Server != "" {
		if off, rtt, err := transport.PingClock(c.pushOpts()); err == nil {
			s.Clock = append(s.Clock, clock.Check("case-server", c.cfg.Server, off, rtt))
		}
	}
	s.Clock = append(s.Clock, c.clockChecks()...)
	printClock(s.Clock)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() { <-sig; fmt.Println("\n  stopping ..."); cancel() }()
	defer signal.Stop(sig)

	var res *acquire.Result
	var err error
	switch what {
	case "disk":
		if *device == "" {
			return errors.New("--device is required (see 'ircollect acquire list')")
		}
		var size int64
		if disks, lerr := acquire.ListDisks(); lerr == nil {
			for _, d := range disks {
				if d.Path == *device {
					size = d.Size
				}
			}
		}
		fmt.Printf("  Imaging %s (%s) to %s\n", *device, humanSize(size), c.cfg.Out)
		res, err = s.ImageDisk(ctx, acquire.DiskOptions{Device: *device, Size: size, SplitBytes: *splitGB << 30, Verify: *verify,
			Format: strings.ToLower(*format), Compress: true})
	case "memory":
		res, err = s.CaptureMemory(ctx)
	case "pcap":
		res, err = s.CapturePackets(ctx, acquire.PcapOptions{Interface: *iface, Duration: *dur, MaxMB: *maxMB})
	default:
		fmt.Print(acquireUsage)
		return fmt.Errorf("unknown acquisition %q", what)
	}
	if res != nil {
		printAcq(res)
	}
	return err
}

func printAcq(res *acquire.Result) {
	it := res.Record.Items[0]
	fmt.Printf("\n  Folder    %s\n  Complete  %v\n  Size      %s\n  SHA-256   %s\n", res.Dir, it.Complete, humanSize(it.Size), it.SHA256)
	if it.MD5 != "" {
		fmt.Printf("  MD5       %s\n", it.MD5)
	}
	for _, n := range it.Notes {
		fmt.Println("  Note      " + n)
	}
	if it.Error != "" {
		fmt.Println("  Error     " + it.Error)
	}
	fmt.Println("\n  Large captures are not uploaded: carry the folder to the lab on an encrypted drive.")
	fmt.Println("  Check it there with: ircollect verify <folder>")
	_ = model.AcquisitionSchema
}
