//go:build !windows

package collect

import "os/exec"

func setRawCmdLine(c *exec.Cmd, line string) {}

func isLockedErr(err error) bool { return false }

type shadowSet struct{}

func newShadowSet(func(string, ...any)) *shadowSet { return &shadowSet{} }

func (s *shadowSet) path(p string) (string, error) { return "", errNoShadow }

func (s *shadowSet) cleanup() {}

type noShadowErr struct{}

func (noShadowErr) Error() string { return "shadow copies are Windows-only" }

var errNoShadow = noShadowErr{}
