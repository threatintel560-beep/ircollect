// Package remote collects from devices that cannot run the collector: routers,
// firewalls, VPN gateways and (optionally) ESXi or Linux appliances over SSH.
// Nothing is written to the device; only read-only show/cat commands run.
package remote

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Options for connecting.
type Options struct {
	Host           string
	Port           int
	User           string
	Password       string
	KeyFile        string
	EnablePassword string
	HostKeySHA256  string // optional pin, "SHA256:..." as printed by ssh-keygen -l
	Timeout        time.Duration
}

// Conn is an SSH connection that can redial (some network OSes allow only
// one exec channel per connection).
type Conn struct {
	opt         Options
	cfg         *ssh.ClientConfig
	client      *ssh.Client
	HostKey     string // fingerprint of the key the device presented
	HostKeyType string
	mu          sync.Mutex
}

// Dial connects and authenticates.
func Dial(opt Options) (*Conn, error) {
	if opt.Port == 0 {
		opt.Port = 22
	}
	if opt.Timeout == 0 {
		opt.Timeout = 20 * time.Second
	}
	c := &Conn{opt: opt}
	var auths []ssh.AuthMethod
	if opt.KeyFile != "" {
		b, err := os.ReadFile(opt.KeyFile)
		if err != nil {
			return nil, err
		}
		signer, err := ssh.ParsePrivateKey(b)
		if err != nil {
			return nil, fmt.Errorf("key %s: %w", opt.KeyFile, err)
		}
		auths = append(auths, ssh.PublicKeys(signer))
	}
	if opt.Password != "" {
		pw := opt.Password
		auths = append(auths, ssh.Password(pw),
			ssh.KeyboardInteractive(func(name, instr string, qs []string, echos []bool) ([]string, error) {
				ans := make([]string, len(qs))
				for i := range qs {
					ans[i] = pw
				}
				return ans, nil
			}))
	}
	// Network gear in the field often only speaks old algorithms. We are a
	// read-only client, so accept them rather than fail to collect.
	kex, ciphers, macs, hostKeys := sshAlgorithms()
	c.cfg = &ssh.ClientConfig{
		User:    opt.User,
		Auth:    auths,
		Timeout: opt.Timeout,
		Config: ssh.Config{
			KeyExchanges: kex,
			Ciphers:      ciphers,
			MACs:         macs,
		},
		HostKeyAlgorithms: hostKeys,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			sum := sha256.Sum256(key.Marshal())
			fp := "SHA256:" + strings.TrimRight(base64.StdEncoding.EncodeToString(sum[:]), "=")
			c.HostKey, c.HostKeyType = fp, key.Type()
			if opt.HostKeySHA256 != "" && opt.HostKeySHA256 != fp {
				return fmt.Errorf("host key mismatch: device presented %s, expected %s", fp, opt.HostKeySHA256)
			}
			return nil
		},
	}
	if err := c.dial(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Conn) dial() error {
	addr := net.JoinHostPort(c.opt.Host, fmt.Sprint(c.opt.Port))
	cl, err := ssh.Dial("tcp", addr, c.cfg)
	if err != nil {
		return err
	}
	c.client = cl
	return nil
}

func (c *Conn) newSession() (*ssh.Session, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.client.NewSession()
	if err == nil {
		return s, nil
	}
	c.client.Close()
	if derr := c.dial(); derr != nil {
		return nil, fmt.Errorf("%v; redial: %w", err, derr)
	}
	return c.client.NewSession()
}

// Exec runs one command on a new exec channel.
func (c *Conn) Exec(ctx context.Context, cmd string, stdout, stderr io.Writer) (int, error) {
	s, err := c.newSession()
	if err != nil {
		return -1, err
	}
	defer s.Close()
	s.Stdout, s.Stderr = stdout, stderr
	done := make(chan error, 1)
	go func() { done <- s.Run(cmd) }()
	select {
	case err := <-done:
		var ee *ssh.ExitError
		if errors.As(err, &ee) {
			return ee.ExitStatus(), nil
		}
		var em *ssh.ExitMissingError
		if errors.As(err, &em) {
			return 0, nil
		}
		if err != nil {
			return -1, err
		}
		return 0, nil
	case <-ctx.Done():
		s.Signal(ssh.SIGKILL)
		s.Close()
		return -1, ctx.Err()
	}
}

// ExecString is Exec returning stdout as a string.
func (c *Conn) ExecString(ctx context.Context, cmd string) (string, error) {
	var out, errb bytes.Buffer
	code, err := c.Exec(ctx, cmd, &out, &errb)
	if err != nil {
		return out.String(), err
	}
	if code != 0 && out.Len() == 0 {
		return "", fmt.Errorf("exit %d: %s", code, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

// Close closes the connection.
func (c *Conn) Close() error {
	if c.client != nil {
		return c.client.Close()
	}
	return nil
}

// Shell is an interactive CLI session for network OSes, where commands must
// be typed at a prompt.
type Shell struct {
	sess   *ssh.Session
	stdin  io.WriteCloser
	mu     sync.Mutex
	buf    bytes.Buffer
	signal chan struct{}
	closed chan struct{}
	pager  *regexp.Regexp
	prompt string
	last   time.Time
}

var ansiRe = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[()][A-Za-z0-9]|\x1b[=>]`)

// DefaultPager matches common "more" prompts.
const DefaultPager = `(?i)(--\s*more\s*--|<--- More --->|\(more\)|-- More --|Press any key to continue|-- \[Q quit\|D dump\|down\])\s*$`

// OpenShell starts an interactive shell and learns the prompt.
func (c *Conn) OpenShell(pager string) (*Shell, error) {
	s, err := c.newSession()
	if err != nil {
		return nil, err
	}
	modes := ssh.TerminalModes{ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 38400, ssh.TTY_OP_OSPEED: 38400}
	if err := s.RequestPty("vt100", 1000, 511, modes); err != nil {
		s.Close()
		return nil, fmt.Errorf("pty: %w", err)
	}
	stdin, err := s.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := s.StdoutPipe()
	if err != nil {
		return nil, err
	}
	s.Stderr = io.Discard
	if err := s.Shell(); err != nil {
		return nil, err
	}
	if pager == "" {
		pager = DefaultPager
	}
	sh := &Shell{sess: s, stdin: stdin, signal: make(chan struct{}, 1), closed: make(chan struct{}), pager: regexp.MustCompile(pager)}
	go sh.read(stdout)
	// Let the banner and first prompt arrive, then nudge.
	sh.waitIdle(3*time.Second, 15*time.Second)
	sh.send("")
	sh.waitIdle(2*time.Second, 10*time.Second)
	sh.prompt = lastLine(sh.take())
	if sh.prompt == "" {
		return nil, errors.New("could not detect the device prompt")
	}
	return sh, nil
}

func (sh *Shell) read(r io.Reader) {
	b := make([]byte, 32*1024)
	for {
		n, err := r.Read(b)
		if n > 0 {
			sh.mu.Lock()
			sh.buf.Write(b[:n])
			sh.last = time.Now()
			// Answer pagers so long output keeps flowing.
			tail := tailString(&sh.buf, 200)
			if loc := sh.pager.FindStringIndex(tail); loc != nil {
				cut := len(tail) - loc[0]
				sh.buf.Truncate(sh.buf.Len() - cut)
				sh.mu.Unlock()
				reply := " "
				if strings.Contains(tail[loc[0]:], "D dump") {
					reply = "D" // RouterOS: print the rest without paging
				}
				sh.stdin.Write([]byte(reply))
			} else {
				sh.mu.Unlock()
			}
			select {
			case sh.signal <- struct{}{}:
			default:
			}
		}
		if err != nil {
			close(sh.closed)
			return
		}
	}
}

func tailString(b *bytes.Buffer, n int) string {
	d := b.Bytes()
	if len(d) > n {
		d = d[len(d)-n:]
	}
	return ansiRe.ReplaceAllString(string(d), "")
}

func (sh *Shell) send(line string) { sh.stdin.Write([]byte(line + "\n")) }

func (sh *Shell) take() string {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	s := clean(sh.buf.String())
	sh.buf.Reset()
	return s
}

func (sh *Shell) waitIdle(idle, max time.Duration) {
	deadline := time.Now().Add(max)
	for time.Now().Before(deadline) {
		sh.mu.Lock()
		quiet := !sh.last.IsZero() && time.Since(sh.last) >= idle
		sh.mu.Unlock()
		if quiet {
			return
		}
		select {
		case <-sh.closed:
			return
		case <-time.After(200 * time.Millisecond):
		}
	}
}

var passwordPrompt = regexp.MustCompile(`(?i)password:\s*$`)

// Run types a command and returns its output, without the echoed command
// and the trailing prompt. Prompt changes (e.g. after "enable") are learned.
func (sh *Shell) Run(ctx context.Context, cmd string, secret string) (string, error) {
	sh.take()
	sh.mu.Lock()
	sh.last = time.Now()
	sh.mu.Unlock()
	sh.send(cmd)
	base := strings.TrimRight(sh.prompt, "#>$%: ")
	idleLimit := 120 * time.Second
	answered := false
	for {
		select {
		case <-ctx.Done():
			return sh.take(), ctx.Err()
		case <-sh.closed:
			return sh.take(), errors.New("session closed by device")
		case <-sh.signal:
		case <-time.After(300 * time.Millisecond):
		}
		sh.mu.Lock()
		tail := clean(tailString(&sh.buf, 400))
		since := time.Since(sh.last)
		sh.mu.Unlock()
		ll := lastLine(tail)
		if passwordPrompt.MatchString(ll) && !answered {
			// Answer once; with no enable password an empty line makes the
			// device refuse and return to the prompt instead of hanging.
			sh.send(secret)
			answered = true
			continue
		}
		// Prompt is back: same hostname prefix, ends in a prompt char, and the
		// device has been quiet briefly (prompts can appear inside output).
		if p := promptIn(ll, base); p != "" && since > 400*time.Millisecond {
			out := sh.take()
			sh.prompt = p
			return stripEchoAndPrompt(out, cmd), nil
		}
		if since > idleLimit {
			return stripEchoAndPrompt(sh.take(), cmd), fmt.Errorf("no prompt after %s of silence", idleLimit)
		}
	}
}

// Prompt returns the last seen prompt, e.g. "edge-rtr1#".
func (sh *Shell) Prompt() string { return sh.prompt }

// Close ends the session.
func (sh *Shell) Close() {
	sh.send("exit")
	sh.sess.Close()
}

// promptIn returns the prompt at the end of line ll, if there is one. The
// prompt starts with the device's base name (hostname or user@host) and may
// carry a mode, e.g. "rtr1(config)#". It can follow other text on the same
// line, as after a password prompt that the device did not end with a newline.
func promptIn(ll, base string) string {
	if ll == "" || base == "" || !strings.ContainsAny(ll[len(ll)-1:], "#>$%") {
		return ""
	}
	i := strings.LastIndex(ll, base)
	if i < 0 || (i > 0 && ll[i-1] != ' ') {
		return ""
	}
	cand := ll[i:]
	if len(cand)-len(base) > 40 || strings.Contains(cand[len(base):], " ") && !strings.HasPrefix(cand[len(base):], " ") {
		return ""
	}
	return cand
}

func clean(s string) string {
	s = ansiRe.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "")
	// Remove backspace sequences left by pagers.
	for strings.Contains(s, "\b") {
		i := strings.Index(s, "\b")
		if i == 0 {
			s = s[1:]
		} else {
			s = s[:i-1] + s[i+1:]
		}
	}
	return s
}

func lastLine(s string) string {
	s = strings.TrimRight(s, "\n ")
	if i := strings.LastIndex(s, "\n"); i >= 0 {
		s = s[i+1:]
	}
	return strings.TrimSpace(s)
}

func stripEchoAndPrompt(out, cmd string) string {
	lines := strings.Split(out, "\n")
	if len(lines) > 0 && strings.Contains(lines[0], strings.TrimSpace(cmd)) {
		lines = lines[1:]
	}
	if len(lines) > 0 {
		lines = lines[:len(lines)-1]
	}
	return strings.Join(lines, "\n") + "\n"
}
