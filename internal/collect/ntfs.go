package collect

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ircollect/internal/model"
	"ircollect/internal/ntfsraw"
	"ircollect/internal/profile"
)

// doNTFS copies NTFS metadata files ($MFT, $LogFile, $UsnJrnl:$J, $Secure:$SDS)
// straight from the raw volume. Paths look like C:\$MFT or
// C:\$Extend\$UsnJrnl:$J. Sparse ranges (the empty head of $J) are skipped.
func (s *Session) doNTFS(ctx context.Context, it *profile.Item, dir string, a *model.Action) {
	vols := map[string]*ntfsraw.Volume{}
	defer func() {
		for _, v := range vols {
			v.Close()
		}
	}()
	var errs []string
	copied := 0
	for _, p := range it.Paths {
		dev, rel, err := ntfsraw.DeviceFor(p)
		if it.Device != "" {
			dev, rel, err = it.Device, strings.TrimLeft(p[strings.Index(p, ":")+1:], `\/`), nil
		}
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		v := vols[dev]
		if v == nil {
			if v, err = ntfsraw.Open(dev); err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", dev, err))
				continue
			}
			vols[dev] = v
		}
		st, err := v.OpenFile(rel)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", p, err))
			continue
		}
		// ':' is not allowed in Windows file names: $UsnJrnl:$J -> $UsnJrnl_$J
		dst := filepath.Join(dir, "files", destPath(strings.ReplaceAll(p[:2]+strings.ReplaceAll(p[2:], ":", "_"), "/", `\`)))
		os.MkdirAll(filepath.Dir(dst), 0o700)
		f, err := os.Create(dst)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		n, skipped, cerr := st.CopyTo(ctx, f, true)
		f.Close()
		if cerr != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", p, cerr))
		}
		rel2, _ := filepath.Rel(s.pkgDir, dst)
		now := time.Now().UTC()
		s.copied[filepath.ToSlash(rel2)] = copyInfo{orig: p, mtime: &now, size: st.Size, rawNTFS: true, truncated: skipped > 0}
		if skipped > 0 {
			s.Notes = append(s.Notes, fmt.Sprintf("%s: %d sparse bytes skipped; %d data bytes copied", p, skipped, n))
		}
		copied++
	}
	a.Command = "raw NTFS read of " + strings.Join(it.Paths, ", ")
	if len(errs) > 0 {
		a.Error = fmt.Sprintf("copied %d of %d; %s", copied, len(it.Paths), strings.Join(errs, "; "))
	}
}
