package ewf

import (
	"bytes"
	"compress/zlib"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/adler32"
	"io"
	"os"
	"strings"
)

// Check is the outcome of reading an image back.
type Check struct {
	MediaBytes   int64
	MD5, SHA256  string // of the media as decoded
	StoredMD5    string // from the hash section
	Chunks       int
	Segments     int
	ChecksumErrs []string
}

// Verify decodes every chunk of an image (segment paths in order, or just the
// .E01: later segments are found next to it), checks every section and chunk
// checksum, and hashes the media.
func Verify(first string) (*Check, error) {
	paths, err := segmentPaths(first)
	if err != nil {
		return nil, err
	}
	c := &Check{Segments: len(paths)}
	md, sh := md5.New(), sha256.New()
	out := io.MultiWriter(md, sh)
	var mediaSize int64 = -1
	for si, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		fi, _ := f.Stat()
		hdr := make([]byte, fileHeaderSize)
		if _, err := io.ReadFull(f, hdr); err != nil || !bytes.Equal(hdr[:8], evfSignature) {
			f.Close()
			return nil, fmt.Errorf("%s: not an EWF-E01 segment", p)
		}
		if n := int(binary.LittleEndian.Uint16(hdr[9:])); n != si+1 {
			f.Close()
			return nil, fmt.Errorf("%s: segment number %d, expected %d", p, n, si+1)
		}
		off := int64(fileHeaderSize)
		var sectorsEnd int64
		for {
			d := make([]byte, descriptorSize)
			if _, err := f.ReadAt(d, off); err != nil {
				f.Close()
				return nil, fmt.Errorf("%s: reading section at %d: %w", p, off, err)
			}
			if adler32.Checksum(d[:72]) != binary.LittleEndian.Uint32(d[72:]) {
				c.ChecksumErrs = append(c.ChecksumErrs, fmt.Sprintf("%s: section descriptor at %d", p, off))
			}
			typ := strings.TrimRight(string(d[:16]), "\x00")
			next := int64(binary.LittleEndian.Uint64(d[16:]))
			size := int64(binary.LittleEndian.Uint64(d[24:]))
			switch typ {
			case "volume", "data":
				v := make([]byte, volumeDataSize)
				f.ReadAt(v, off+descriptorSize)
				if adler32.Checksum(v[:1048]) != binary.LittleEndian.Uint32(v[1048:]) {
					c.ChecksumErrs = append(c.ChecksumErrs, fmt.Sprintf("%s: %s section", p, typ))
				}
				if typ == "volume" {
					mediaSize = int64(binary.LittleEndian.Uint64(v[16:])) * int64(binary.LittleEndian.Uint32(v[12:]))
				}
			case "sectors":
				sectorsEnd = off + size
			case "table":
				if err := readTable(f, off, sectorsEnd, out, c, p); err != nil {
					f.Close()
					return nil, err
				}
			case "hash":
				h := make([]byte, 36)
				f.ReadAt(h, off+descriptorSize)
				c.StoredMD5 = hex.EncodeToString(h[:16])
			}
			if typ == "done" || typ == "next" || next == off || next <= 0 || next >= fi.Size() {
				break
			}
			off = next
		}
		f.Close()
	}
	c.MD5, c.SHA256 = hex.EncodeToString(md.Sum(nil)), hex.EncodeToString(sh.Sum(nil))
	if mediaSize >= 0 && c.MediaBytes < mediaSize-BytesPerSector {
		return c, fmt.Errorf("image holds %d bytes but the volume section says %d", c.MediaBytes, mediaSize)
	}
	if c.StoredMD5 != "" && c.StoredMD5 != c.MD5 {
		return c, fmt.Errorf("decoded media MD5 %s does not match the stored MD5 %s", c.MD5, c.StoredMD5)
	}
	if len(c.ChecksumErrs) > 0 {
		return c, fmt.Errorf("%d checksum error(s), first: %s", len(c.ChecksumErrs), c.ChecksumErrs[0])
	}
	return c, nil
}

func readTable(f *os.File, off, sectorsEnd int64, out io.Writer, c *Check, p string) error {
	h := make([]byte, 24)
	f.ReadAt(h, off+descriptorSize)
	if adler32.Checksum(h[:20]) != binary.LittleEndian.Uint32(h[20:]) {
		c.ChecksumErrs = append(c.ChecksumErrs, fmt.Sprintf("%s: table header at %d", p, off))
	}
	n := int(binary.LittleEndian.Uint32(h[0:]))
	base := int64(binary.LittleEndian.Uint64(h[8:]))
	raw := make([]byte, 4*n+4)
	f.ReadAt(raw, off+descriptorSize+24)
	if adler32.Checksum(raw[:4*n]) != binary.LittleEndian.Uint32(raw[4*n:]) {
		c.ChecksumErrs = append(c.ChecksumErrs, fmt.Sprintf("%s: table entries at %d", p, off))
	}
	for i := 0; i < n; i++ {
		e := binary.LittleEndian.Uint32(raw[4*i:])
		start := base + int64(e&^compressedFlag)
		end := sectorsEnd
		if i+1 < n {
			end = base + int64(binary.LittleEndian.Uint32(raw[4*i+4:])&^compressedFlag)
		}
		if end <= start {
			return fmt.Errorf("%s: chunk %d has no data", p, c.Chunks)
		}
		buf := make([]byte, end-start)
		if _, err := f.ReadAt(buf, start); err != nil {
			return fmt.Errorf("%s: chunk %d: %w", p, c.Chunks, err)
		}
		var data []byte
		if e&compressedFlag != 0 {
			zr, err := zlib.NewReader(bytes.NewReader(buf))
			if err != nil {
				return fmt.Errorf("%s: chunk %d: %w", p, c.Chunks, err)
			}
			data, err = io.ReadAll(zr)
			if err != nil {
				return fmt.Errorf("%s: chunk %d does not decompress: %w", p, c.Chunks, err)
			}
		} else {
			if len(buf) < 4 {
				return errors.New("short chunk")
			}
			data = buf[:len(buf)-4]
			if adler32.Checksum(data) != binary.LittleEndian.Uint32(buf[len(buf)-4:]) {
				c.ChecksumErrs = append(c.ChecksumErrs, fmt.Sprintf("%s: chunk %d", p, c.Chunks))
			}
		}
		out.Write(data)
		c.MediaBytes += int64(len(data))
		c.Chunks++
	}
	return nil
}

// segmentPaths finds base.E01, base.E02, ... next to the first segment.
func segmentPaths(first string) ([]string, error) {
	if !strings.HasSuffix(strings.ToUpper(first), ".E01") {
		return nil, fmt.Errorf("%s: give the .E01 segment", first)
	}
	base := first[:len(first)-4]
	var out []string
	for n := 1; ; n++ {
		p := SegmentName(base, n)
		if _, err := os.Stat(p); err != nil {
			break
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: not found", first)
	}
	return out, nil
}
