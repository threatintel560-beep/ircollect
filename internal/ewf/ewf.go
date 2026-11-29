// Package ewf writes and reads Expert Witness (EWF-E01, "EnCase 6") disk
// images: zlib-compressed 32 KiB chunks with per-section Adler-32 checksums,
// split into .E01, .E02, ... segment files, with the MD5 and SHA-1 of the
// media stored in the image. The format is described in Joachim Metz's
// "Expert Witness Compression Format" specification (libewf project). Images
// written here are checked with libewf's ewfverify in the tests when it is
// installed.
package ewf

import (
	"bytes"
	"compress/zlib"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"hash/adler32"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	BytesPerSector   = 512
	SectorsPerChunk  = 64
	ChunkSize        = BytesPerSector * SectorsPerChunk // 32 KiB
	maxTableEntries  = 16375                            // EnCase's limit per table
	descriptorSize   = 76
	fileHeaderSize   = 13
	volumeDataSize   = 1052
	compressedFlag   = 0x80000000
	DefaultSegment   = 2 << 30 // 2 GiB: fits FAT32 and most transfer limits
	minSegmentLength = 1 << 20
)

var evfSignature = []byte{'E', 'V', 'F', 0x09, 0x0d, 0x0a, 0xff, 0x00}

// Info goes into the image's header section (shown by EnCase, FTK, ewfinfo).
type Info struct {
	Case, Evidence, Description, Examiner, Notes string
	Acquired                                     time.Time
}

// Options configures a Writer.
type Options struct {
	MediaSize    int64 // bytes; must be known up front (the volume section records it)
	SegmentBytes int64 // maximum segment file size; 0 = DefaultSegment
	Compress     bool  // zlib-compress chunks (fast level)
	Info         Info
	Physical     bool // the source is a physical device
}

// Segment is one written segment file.
type Segment struct {
	Name   string
	Size   int64
	SHA256 string
}

// Writer writes media bytes into E01 segment files.
type Writer struct {
	dir, base string
	o         Options
	chunks    uint32 // total chunks the media needs
	f         *os.File
	segNo     int
	off       int64 // current offset in the segment file
	segs      []Segment

	buf       []byte // pending chunk
	written   int64
	md, sh1   hash.Hash
	sh256     hash.Hash
	zbuf      bytes.Buffer
	zw        *zlib.Writer
	volume    []byte
	volOffset int64 // offset of the volume section in segment 1

	// current sectors group
	group      bool
	groupStart int64 // offset of the sectors section descriptor
	entries    []uint32
	groupMax   int
}

// NewWriter starts an image named base.E01 (and .E02 ...) in dir.
func NewWriter(dir, base string, o Options) (*Writer, error) {
	if o.MediaSize <= 0 {
		return nil, errors.New("ewf: media size must be known")
	}
	if o.SegmentBytes <= 0 {
		o.SegmentBytes = DefaultSegment
	}
	if o.SegmentBytes < minSegmentLength {
		o.SegmentBytes = minSegmentLength
	}
	if o.Info.Acquired.IsZero() {
		o.Info.Acquired = time.Now()
	}
	w := &Writer{dir: dir, base: base, o: o, md: md5.New(), sh1: sha1.New(), sh256: sha256.New(),
		buf: make([]byte, 0, ChunkSize)}
	w.chunks = uint32((o.MediaSize + ChunkSize - 1) / ChunkSize)
	// Chunks per sectors section: bounded by the table limit and the segment size.
	w.groupMax = maxTableEntries
	if per := int((o.SegmentBytes - 64<<10) / (ChunkSize + 4)); per < w.groupMax {
		w.groupMax = per
	}
	if w.groupMax < 1 {
		w.groupMax = 1
	}
	w.zw, _ = zlib.NewWriterLevel(&w.zbuf, zlib.BestSpeed)
	w.volume = w.volumeData(w.chunks, uint64((o.MediaSize+BytesPerSector-1)/BytesPerSector))
	if err := w.openSegment(); err != nil {
		return nil, err
	}
	return w, nil
}

// SegmentName returns the file name of segment n (1-based): E01..E99, EAA..EZZ, FAA...
func SegmentName(base string, n int) string {
	if n <= 99 {
		return fmt.Sprintf("%s.E%02d", base, n)
	}
	n -= 100
	first := byte('E' + n/(26*26))
	return fmt.Sprintf("%s.%c%c%c", base, first, 'A'+byte(n/26%26), 'A'+byte(n%26))
}

func (w *Writer) openSegment() error {
	w.segNo++
	f, err := os.Create(filepath.Join(w.dir, SegmentName(w.base, w.segNo)))
	if err != nil {
		return err
	}
	w.f, w.off = f, 0
	hdr := make([]byte, fileHeaderSize)
	copy(hdr, evfSignature)
	hdr[8] = 1
	binary.LittleEndian.PutUint16(hdr[9:], uint16(w.segNo))
	if err := w.put(hdr); err != nil {
		return err
	}
	if w.segNo == 1 {
		if err := w.section("header", w.headerData()); err != nil {
			return err
		}
		w.volOffset = w.off
		return w.section("volume", w.volume)
	}
	return w.section("data", w.volume)
}

func (w *Writer) put(b []byte) error {
	n, err := w.f.Write(b)
	w.off += int64(n)
	return err
}

func descriptor(typ string, next, size int64) []byte {
	d := make([]byte, descriptorSize)
	copy(d[:16], typ)
	binary.LittleEndian.PutUint64(d[16:], uint64(next))
	binary.LittleEndian.PutUint64(d[24:], uint64(size))
	binary.LittleEndian.PutUint32(d[72:], adler32.Checksum(d[:72]))
	return d
}

// section writes a whole section whose data is known.
func (w *Writer) section(typ string, data []byte) error {
	size := int64(descriptorSize + len(data))
	if err := w.put(descriptor(typ, w.off+size, size)); err != nil {
		return err
	}
	return w.put(data)
}

func (w *Writer) headerData() []byte {
	t := w.o.Info.Acquired
	date := fmt.Sprintf("%d %d %d %d %d %d", t.Year(), int(t.Month()), t.Day(), t.Hour(), t.Minute(), t.Second())
	clean := func(s string) string { return strings.NewReplacer("\t", " ", "\n", " ", "\r", " ").Replace(s) }
	i := w.o.Info
	text := "1\nmain\nc\tn\ta\te\tt\tav\tov\tm\tu\tp\n" +
		strings.Join([]string{clean(i.Case), clean(i.Evidence), clean(i.Description), clean(i.Examiner), clean(i.Notes),
			"ircollect", "", date, date, "0"}, "\t") + "\n\n"
	var b bytes.Buffer
	zw, _ := zlib.NewWriterLevel(&b, zlib.BestCompression)
	zw.Write([]byte(text))
	zw.Close()
	return b.Bytes()
}

func (w *Writer) volumeData(chunks uint32, sectors uint64) []byte {
	v := make([]byte, volumeDataSize)
	v[0] = 0x01 // fixed disk
	binary.LittleEndian.PutUint32(v[4:], chunks)
	binary.LittleEndian.PutUint32(v[8:], SectorsPerChunk)
	binary.LittleEndian.PutUint32(v[12:], BytesPerSector)
	binary.LittleEndian.PutUint64(v[16:], sectors)
	v[36] = 0x01 // image
	if w.o.Physical {
		v[36] |= 0x02
	}
	if w.o.Compress {
		v[52] = 1 // fast
	}
	binary.LittleEndian.PutUint32(v[56:], SectorsPerChunk) // error granularity
	rand.Read(v[64:80])                                    // set GUID
	binary.LittleEndian.PutUint32(v[1048:], adler32.Checksum(v[:1048]))
	return v
}

// Write adds media bytes.
func (w *Writer) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n := ChunkSize - len(w.buf)
		if n > len(p) {
			n = len(p)
		}
		w.buf = append(w.buf, p[:n]...)
		p = p[n:]
		total += n
		if len(w.buf) == ChunkSize {
			if err := w.flushChunk(); err != nil {
				return total, err
			}
		}
	}
	return total, nil
}

func (w *Writer) flushChunk() error {
	if len(w.buf) == 0 {
		return nil
	}
	data := w.buf
	w.md.Write(data)
	w.sh1.Write(data)
	w.sh256.Write(data)
	w.written += int64(len(data))

	var stored []byte
	compressed := false
	if w.o.Compress {
		w.zbuf.Reset()
		w.zw.Reset(&w.zbuf)
		w.zw.Write(data)
		w.zw.Close()
		if w.zbuf.Len() < len(data) {
			stored, compressed = w.zbuf.Bytes(), true
		}
	}
	if !compressed {
		stored = make([]byte, len(data)+4)
		copy(stored, data)
		binary.LittleEndian.PutUint32(stored[len(data):], adler32.Checksum(data))
	}
	if !w.group {
		if err := w.startGroup(int64(len(stored))); err != nil {
			return err
		}
	}
	rel := w.off - w.groupStart
	if rel >= compressedFlag {
		return errors.New("ewf: sectors section too large")
	}
	e := uint32(rel)
	if compressed {
		e |= compressedFlag
	}
	w.entries = append(w.entries, e)
	if err := w.put(stored); err != nil {
		return err
	}
	w.buf = w.buf[:0]
	if len(w.entries) >= w.groupMax {
		return w.endGroup()
	}
	return nil
}

// startGroup begins a sectors section, opening a new segment if this one is full.
func (w *Writer) startGroup(first int64) error {
	reserve := int64(descriptorSize*2+24*2+8) + int64(w.groupMax)*8 + first + 4096
	if w.off+reserve+int64(w.groupMax)*(ChunkSize+4) > w.o.SegmentBytes && w.off > 4096 {
		if err := w.closeSegment("next"); err != nil {
			return err
		}
		if err := w.openSegment(); err != nil {
			return err
		}
	}
	w.group, w.groupStart, w.entries = true, w.off, w.entries[:0]
	// Placeholder descriptor, rewritten when the group ends.
	return w.put(make([]byte, descriptorSize))
}

func (w *Writer) endGroup() error {
	if !w.group {
		return nil
	}
	end := w.off
	if _, err := w.f.WriteAt(descriptor("sectors", end, end-w.groupStart), w.groupStart); err != nil {
		return err
	}
	tbl := w.tableData()
	if err := w.section("table", tbl); err != nil {
		return err
	}
	if err := w.section("table2", tbl); err != nil {
		return err
	}
	w.group = false
	return nil
}

func (w *Writer) tableData() []byte {
	n := len(w.entries)
	b := make([]byte, 24+4*n+4)
	binary.LittleEndian.PutUint32(b[0:], uint32(n))
	binary.LittleEndian.PutUint64(b[8:], uint64(w.groupStart))
	binary.LittleEndian.PutUint32(b[20:], adler32.Checksum(b[:20]))
	for i, e := range w.entries {
		binary.LittleEndian.PutUint32(b[24+4*i:], e)
	}
	binary.LittleEndian.PutUint32(b[24+4*n:], adler32.Checksum(b[24:24+4*n]))
	return b
}

// closeSegment ends the current segment file with a next or done section.
func (w *Writer) closeSegment(last string) error {
	if err := w.endGroup(); err != nil {
		return err
	}
	if err := w.put(descriptor(last, w.off, descriptorSize)); err != nil {
		return err
	}
	if err := w.f.Sync(); err != nil {
		return err
	}
	name := w.f.Name()
	if err := w.f.Close(); err != nil {
		return err
	}
	sum, size, err := fileSHA(name)
	if err != nil {
		return err
	}
	w.segs = append(w.segs, Segment{Name: filepath.Base(name), Size: size, SHA256: sum})
	w.f = nil
	return nil
}

// Result is what Close reports.
type Result struct {
	Segments           []Segment
	MediaBytes         int64
	MD5, SHA1, SHA256  string
	Chunks             uint32
	TruncatedFromBytes int64 // non-zero when fewer bytes than MediaSize were written
	PaddedBytes        int   // zeros added to complete the last sector (included in the hashes)
}

// Close finishes the image. If fewer bytes than MediaSize arrived (the
// acquisition was stopped), the volume section is rewritten to describe what
// was actually stored, so the image stays readable.
func (w *Writer) Close() (*Result, error) {
	// The format stores whole sectors: zero-pad a partial last sector.
	pad := 0
	if r := int((w.written + int64(len(w.buf))) % BytesPerSector); r != 0 {
		pad = BytesPerSector - r
		w.Write(make([]byte, pad))
	}
	if err := w.flushChunk(); err != nil {
		return nil, err
	}
	md, s1, s256 := w.md.Sum(nil), w.sh1.Sum(nil), w.sh256.Sum(nil)
	if err := w.endGroup(); err != nil {
		return nil, err
	}
	hs := make([]byte, 36)
	copy(hs, md)
	binary.LittleEndian.PutUint32(hs[32:], adler32.Checksum(hs[:32]))
	if err := w.section("hash", hs); err != nil {
		return nil, err
	}
	dg := make([]byte, 80)
	copy(dg, md)
	copy(dg[16:], s1)
	binary.LittleEndian.PutUint32(dg[76:], adler32.Checksum(dg[:76]))
	if err := w.section("digest", dg); err != nil {
		return nil, err
	}
	if err := w.closeSegment("done"); err != nil {
		return nil, err
	}
	res := &Result{Segments: w.segs, MediaBytes: w.written, PaddedBytes: pad, MD5: hex.EncodeToString(md), SHA1: hex.EncodeToString(s1),
		SHA256: hex.EncodeToString(s256), Chunks: uint32((w.written + ChunkSize - 1) / ChunkSize)}
	if w.written-int64(pad) != w.o.MediaSize {
		res.TruncatedFromBytes = w.o.MediaSize
		if err := w.patchVolume(res.Chunks, uint64((w.written+BytesPerSector-1)/BytesPerSector)); err != nil {
			return res, err
		}
	}
	return res, nil
}

func (w *Writer) patchVolume(chunks uint32, sectors uint64) error {
	v := make([]byte, volumeDataSize)
	copy(v, w.volume)
	binary.LittleEndian.PutUint32(v[4:], chunks)
	binary.LittleEndian.PutUint64(v[16:], sectors)
	binary.LittleEndian.PutUint32(v[1048:], adler32.Checksum(v[:1048]))
	name := filepath.Join(w.dir, w.segs[0].Name)
	f, err := os.OpenFile(name, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	if _, err := f.WriteAt(v, w.volOffset+descriptorSize); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	sum, size, err := fileSHA(name)
	w.segs[0].SHA256, w.segs[0].Size = sum, size
	return err
}

func fileSHA(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, err
}
