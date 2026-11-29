// Package ntfsraw reads NTFS volumes directly, bypassing Windows file locks:
// $MFT, $LogFile, $UsnJrnl:$J, registry hives and other locked files can be
// copied without creating a Volume Shadow Copy, and the whole MFT can be
// enumerated far faster than walking directories. It uses Velocidex's
// go-ntfs parser (the one Velociraptor uses).
package ntfsraw

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"www.velocidex.com/golang/go-ntfs/parser"
)

// Volume is an open NTFS volume or image.
type Volume struct {
	f   *os.File
	ctx *parser.NTFSContext
}

// Open opens a volume: `\\.\C:` on Windows, or an image file anywhere.
func Open(device string) (*Volume, error) {
	f, err := os.Open(device)
	if err != nil {
		return nil, err
	}
	paged, err := parser.NewPagedReader(&readerAt{f}, 0x1000, 20000)
	if err != nil {
		f.Close()
		return nil, err
	}
	ctx, err := parser.GetNTFSContext(paged, 0)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("%s is not an NTFS volume: %w", device, err)
	}
	return &Volume{f: f, ctx: ctx}, nil
}

// DeviceFor returns the raw device for a Windows path such as C:\Windows\x.
func DeviceFor(path string) (device, rel string, err error) {
	if len(path) < 2 || path[1] != ':' {
		return "", "", errors.New("not a drive-letter path: " + path)
	}
	return `\\.\` + strings.ToUpper(path[:1]) + ":", strings.TrimLeft(path[2:], `\/`), nil
}

// readerAt tolerates short reads at the end of a device.
type readerAt struct{ f *os.File }

func (r *readerAt) ReadAt(p []byte, off int64) (int, error) {
	n, err := r.f.ReadAt(p, off)
	if err == io.EOF && n > 0 {
		err = nil
	}
	return n, err
}

// Close releases the volume.
func (v *Volume) Close() error {
	v.ctx.Close()
	return v.f.Close()
}

// Stream is an open file or alternate data stream.
type Stream struct {
	r    parser.RangeReaderAt
	Size int64
}

// OpenFile opens a path relative to the volume root. Alternate data streams
// use a colon: `$Extend\$UsnJrnl:$J`, `Users\bob\x.exe:Zone.Identifier`.
func (v *Volume) OpenFile(rel string) (*Stream, error) {
	rel = strings.ReplaceAll(strings.TrimLeft(rel, `\/`), `\`, "/")
	r, err := parser.GetDataForPath(v.ctx, rel)
	if err != nil {
		return nil, err
	}
	return &Stream{r: r, Size: parser.RangeSize(r)}, nil
}

// CopyTo writes the stream to w. Sparse ranges (the empty head of $J) are
// skipped when skipSparse is set; the number of skipped bytes is returned.
func (s *Stream) CopyTo(ctx context.Context, w io.Writer, skipSparse bool) (written, skipped int64, err error) {
	buf := make([]byte, 1<<20)
	for _, rng := range s.r.Ranges() {
		if rng.IsSparse {
			if skipSparse {
				skipped += rng.Length
				continue
			}
		}
		for off := rng.Offset; off < rng.Offset+rng.Length; {
			if ctx.Err() != nil {
				return written, skipped, ctx.Err()
			}
			n := int64(len(buf))
			if rem := rng.Offset + rng.Length - off; rem < n {
				n = rem
			}
			got, rerr := s.r.ReadAt(buf[:n], off)
			if got > 0 {
				if _, werr := w.Write(buf[:got]); werr != nil {
					return written, skipped, werr
				}
				written += int64(got)
				off += int64(got)
			}
			if rerr != nil && rerr != io.EOF {
				return written, skipped, rerr
			}
			if got == 0 {
				break
			}
		}
	}
	return written, skipped, nil
}

// Reader exposes the stream as an io.Reader (sparse ranges read as zeros).
func (s *Stream) Reader() io.Reader { return io.NewSectionReader(s.r, 0, s.Size) }

// Entry is one MFT record of interest.
type Entry struct {
	Path     string // relative to the volume root, backslash-separated
	Size     int64
	IsDir    bool
	InUse    bool
	Created  time.Time
	Modified time.Time
	Changed  time.Time
	Accessed time.Time
	HasADS   bool
}

// Walk enumerates every in-use MFT record and calls fn for each one. It reads
// the MFT sequentially, which is much faster than walking directories.
func (v *Volume) Walk(ctx context.Context, fn func(Entry) error) error {
	mft, err := parser.GetDataForPath(v.ctx, "$MFT")
	if err != nil {
		return err
	}
	ch := parser.ParseMFTFile(ctx, mft, parser.RangeSize(mft), v.ctx.ClusterSize, v.ctx.GetRecordSize())
	for h := range ch {
		if !h.InUse {
			continue
		}
		e := Entry{Path: strings.TrimLeft(strings.ReplaceAll(h.FullPath(), "/", `\`), `\`), Size: h.FileSize, IsDir: h.IsDir, InUse: h.InUse,
			Created: h.Created0x10, Modified: h.LastModified0x10, Changed: h.LastRecordChange0x10, Accessed: h.LastAccess0x10, HasADS: h.HasADS}
		if err := fn(e); err != nil {
			// drain so the parser goroutine exits
			for range ch {
			}
			return err
		}
	}
	return ctx.Err()
}
