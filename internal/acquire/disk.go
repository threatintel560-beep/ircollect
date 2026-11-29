package acquire

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"time"

	"ircollect/internal/ewf"
	"ircollect/internal/model"
)

// Disk is a physical disk that can be imaged.
type Disk struct {
	Path      string `json:"path"` // \\.\PhysicalDrive0, /dev/sda, /dev/rdisk0
	Name      string `json:"name"`
	Model     string `json:"model,omitempty"`
	Size      int64  `json:"size"`
	Removable bool   `json:"removable"`
	System    bool   `json:"system"` // holds the running OS
	Note      string `json:"note,omitempty"`
}

// ListDisks returns the physical disks on this machine.
func ListDisks() ([]Disk, error) { return listDisks() }

// DiskOptions configures an image.
type DiskOptions struct {
	Device     string
	Size       int64  // from ListDisks; 0 = find out by seeking
	SplitBytes int64  // raw: 0 = one file (.dd), otherwise .001, .002 ...; e01: segment size (0 = 2 GiB)
	Verify     bool   // re-read the written image and compare hashes
	Format     string // "raw" (default) or "e01"
	Compress   bool   // e01: zlib-compress chunks
}

// sink receives image bytes and reports the files it wrote.
type sink interface {
	io.Writer
	finish() ([]model.AcqFile, []string, error)
}

func (w *splitWriter) finish() ([]model.AcqFile, []string, error) {
	err := w.closePart()
	return w.parts, nil, err
}

type ewfSink struct{ w *ewf.Writer }

func (e *ewfSink) Write(p []byte) (int, error) { return e.w.Write(p) }
func (e *ewfSink) finish() ([]model.AcqFile, []string, error) {
	res, err := e.w.Close()
	if res == nil {
		return nil, nil, err
	}
	var files []model.AcqFile
	for _, sg := range res.Segments {
		files = append(files, model.AcqFile{Name: sg.Name, Size: sg.Size, SHA256: sg.SHA256})
	}
	notes := []string{fmt.Sprintf("EWF-E01 image (%d segment(s), %d chunks of 32 KiB); MD5 %s and SHA-1 %s are stored inside the image", len(files), res.Chunks, res.MD5, res.SHA1)}
	if res.PaddedBytes > 0 {
		notes = append(notes, fmt.Sprintf("the media size was not a whole number of sectors: the image adds %d zero bytes at the end; the SHA-256 in this record covers the original bytes only", res.PaddedBytes))
	}
	return files, notes, err
}

const (
	chunk  = 1 << 20 // read size; a multiple of every sector size
	sector = 512
)

// ImageDisk writes a raw (dd) image of a device, hashing as it goes.
// Unreadable sectors are zero-filled and recorded, so a failing disk still
// yields an image of everything that could be read.
func (s *Session) ImageDisk(ctx context.Context, o DiskOptions) (*Result, error) {
	f, err := os.Open(o.Device)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w (run as administrator/root)", o.Device, err)
	}
	defer f.Close()
	size := o.Size
	if size <= 0 {
		if end, err := f.Seek(0, io.SeekEnd); err == nil && end > 0 {
			size = end
		}
	}
	if size <= 0 {
		return nil, fmt.Errorf("cannot determine the size of %s", o.Device)
	}
	dir, err := s.newDir("disk")
	if err != nil {
		return nil, err
	}
	if free, err := FreeBytes(dir); err == nil && free < size+64<<20 {
		os.Remove(dir)
		return nil, fmt.Errorf("not enough free space in %s: need %d bytes, have %d", s.OutRoot, size, free)
	}
	base := "disk-" + safe(filepath.Base(o.Device))
	item, err := s.imageFrom(ctx, f, size, dir, base, o)
	item.Target = o.Device
	res, ferr := s.finish(dir, item)
	if ferr != nil {
		return nil, ferr
	}
	return res, err
}

// splitWriter writes parts of at most limit bytes and hashes each part.
type splitWriter struct {
	dir, base string
	limit     int64
	cur       *os.File
	curN      int64
	curHash   hash.Hash
	parts     []model.AcqFile
}

func (w *splitWriter) name(i int) string {
	if w.limit <= 0 {
		return w.base + ".dd"
	}
	return fmt.Sprintf("%s.%03d", w.base, i)
}

func (w *splitWriter) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		if w.cur == nil {
			f, err := os.Create(filepath.Join(w.dir, w.name(len(w.parts)+1)))
			if err != nil {
				return total, err
			}
			w.cur, w.curN, w.curHash = f, 0, sha256.New()
		}
		n := len(p)
		if w.limit > 0 && int64(n) > w.limit-w.curN {
			n = int(w.limit - w.curN)
		}
		m, err := w.cur.Write(p[:n])
		w.curHash.Write(p[:m])
		w.curN += int64(m)
		total += m
		if err != nil {
			return total, err
		}
		p = p[m:]
		if w.limit > 0 && w.curN >= w.limit {
			if err := w.closePart(); err != nil {
				return total, err
			}
		}
	}
	return total, nil
}

func (w *splitWriter) closePart() error {
	if w.cur == nil {
		return nil
	}
	err := w.cur.Sync()
	if cerr := w.cur.Close(); err == nil {
		err = cerr
	}
	w.parts = append(w.parts, model.AcqFile{Name: filepath.Base(w.cur.Name()), Size: w.curN, SHA256: hex.EncodeToString(w.curHash.Sum(nil))})
	w.cur = nil
	return err
}

func (s *Session) imageFrom(ctx context.Context, src io.ReaderAt, size int64, dir, base string, o DiskOptions) (model.AcqItem, error) {
	item := model.AcqItem{Type: "disk", Tool: "ircollect (native raw imager)", Started: time.Now().UTC(), Size: size}
	md, sh := md5.New(), sha256.New()
	var out sink = &splitWriter{dir: dir, base: base, limit: o.SplitBytes}
	if o.Format == "e01" {
		ew, err := ewf.NewWriter(dir, base, ewf.Options{MediaSize: size, SegmentBytes: o.SplitBytes, Compress: o.Compress,
			Physical: true, Info: ewf.Info{Case: s.Case, Evidence: o.Device, Examiner: s.Operator, Description: "ircollect disk acquisition",
				Notes: "source " + s.Source.SourceID + " " + s.Source.Hostname, Acquired: item.Started}})
		if err != nil {
			return item, err
		}
		out = &ewfSink{w: ew}
		item.Tool = "ircollect (native EWF-E01 imager)"
	}
	w := io.MultiWriter(out, md, sh)
	buf := make([]byte, chunk)
	zero := make([]byte, chunk)
	var off int64
	lastReport := time.Now()
	var runErr error
	for off < size {
		if ctx.Err() != nil {
			runErr = ctx.Err()
			break
		}
		n := int64(chunk)
		if size-off < n {
			n = size - off
		}
		got, err := src.ReadAt(buf[:n], off)
		if err != nil && !(errors.Is(err, io.EOF) && int64(got) == n) {
			// Re-read this chunk sector by sector; zero-fill what fails.
			got = int(n)
			for so := int64(0); so < n; so += sector {
				l := int64(sector)
				if n-so < l {
					l = n - so
				}
				if k, serr := src.ReadAt(buf[so:so+l], off+so); serr != nil && !(errors.Is(serr, io.EOF) && int64(k) == l) {
					copy(buf[so:so+l], zero[:l])
					item.BadRanges = appendSpan(item.BadRanges, off+so, l)
				}
			}
		}
		if _, err := w.Write(buf[:got]); err != nil {
			runErr = fmt.Errorf("writing image: %w", err)
			break
		}
		off += int64(got)
		if time.Since(lastReport) > 2*time.Second {
			lastReport = time.Now()
			el := time.Since(item.Started).Seconds()
			s.progress("disk %s: %.1f%% (%d of %d MB, %.0f MB/s)", filepath.Base(base), float64(off)*100/float64(size), off>>20, size>>20, float64(off>>20)/el)
		}
	}
	files, notes, err := out.finish()
	if err != nil && runErr == nil {
		runErr = err
	}
	item.Files = files
	item.Notes = append(item.Notes, notes...)
	item.MD5, item.SHA256 = hex.EncodeToString(md.Sum(nil)), hex.EncodeToString(sh.Sum(nil))
	item.Ended = time.Now().UTC()
	item.Complete = runErr == nil && off == size
	if runErr != nil {
		item.Error = runErr.Error()
		item.Notes = append(item.Notes, fmt.Sprintf("stopped after %d of %d bytes; hashes cover only what was written", off, size))
	}
	if len(item.BadRanges) > 0 {
		var bad int64
		for _, r := range item.BadRanges {
			bad += r.Length
		}
		item.Notes = append(item.Notes, fmt.Sprintf("%d bytes in %d ranges could not be read and were zero-filled", bad, len(item.BadRanges)))
	}
	if item.Complete && o.Verify && o.Format == "e01" {
		s.progress("verifying the written E01 image (decoding every chunk) ...")
		c, err := ewf.Verify(filepath.Join(dir, item.Files[0].Name))
		switch {
		case err != nil:
			item.Complete, item.Error = false, "E01 verification failed: "+err.Error()
		case c.MediaBytes == size && c.SHA256 != item.SHA256:
			item.Complete, item.Error = false, "E01 verification failed: decoded media hashes to "+c.SHA256
		default:
			item.Notes = append(item.Notes, "E01 image decoded and verified after writing (all section and chunk checksums, stored MD5)")
		}
	} else if item.Complete && o.Verify {
		s.progress("verifying the written image ...")
		h := sha256.New()
		for _, p := range item.Files {
			f, err := os.Open(filepath.Join(dir, p.Name))
			if err != nil {
				return item, err
			}
			io.Copy(h, f)
			f.Close()
		}
		if got := hex.EncodeToString(h.Sum(nil)); got != item.SHA256 {
			item.Complete = false
			item.Error = "verification failed: image on disk hashes to " + got
		} else {
			item.Notes = append(item.Notes, "image re-read and verified after writing")
		}
	}
	s.progress("disk image finished: %d MB, sha256 %s", off>>20, item.SHA256)
	if runErr == nil && !item.Complete && item.Error != "" {
		runErr = errors.New(item.Error)
	}
	return item, runErr
}

func appendSpan(spans []model.ByteSpan, off, l int64) []model.ByteSpan {
	if n := len(spans); n > 0 && spans[n-1].Offset+spans[n-1].Length == off {
		spans[n-1].Length += l
		return spans
	}
	return append(spans, model.ByteSpan{Offset: off, Length: l})
}
