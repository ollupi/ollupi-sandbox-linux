package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const searchPath = "/usr/local/bin:/usr/bin:/bin"
const containerPath = searchPath + ":/usr/local/sbin:/usr/sbin:/sbin"
const maxOutput = 1 << 20
const maxTime = 30 * time.Minute

var envKey = regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_]*$")

type command struct {
	Program, Cwd string
	Args         []string
	Env          map[string]string
	Timeout      time.Duration
	Roots        []string
	FullAccess   bool
	Home         string
}

type result struct {
	Stdout, Stderr, Signal string
	ExitCode               int
	TimedOut, Truncated    bool
}

// Keep a fixed prefix and use the second half as a ring once the stream
// overflows. Small writes must not cause a copy of the entire tail.
type capture struct {
	data      []byte
	next      int
	truncated bool
}

const cutMarker = "\n[... output truncated by Linux runner ...]\n"

func (b *capture) Write(p []byte) (int, error) {
	size := len(p)
	n := min(size, maxOutput-len(b.data))
	b.data = append(b.data, p[:n]...)
	p = p[n:]
	if len(p) == 0 {
		return size, nil
	}
	b.truncated = true
	tail := b.data[maxOutput/2:]
	if len(p) >= len(tail) {
		p = p[len(p)-len(tail):]
		b.next = 0
	}
	n = copy(tail[b.next:], p)
	copy(tail, p[n:])
	b.next = (b.next + len(p)) % len(tail)
	return size, nil
}

func (b *capture) String() string {
	if !b.truncated {
		return string(b.data)
	}
	head := maxOutput/2 - len(cutMarker)
	for head > 0 && !utf8.RuneStart(b.data[head]) {
		head--
	}
	tail := b.data[maxOutput/2:]
	var out strings.Builder
	out.Grow(maxOutput)
	out.Write(b.data[:head])
	out.WriteString(cutMarker)
	start := b.next
	for range len(tail) {
		if utf8.RuneStart(tail[start]) {
			if start < b.next {
				out.Write(tail[start:b.next])
			} else {
				out.Write(tail[start:])
				out.Write(tail[:b.next])
			}
			break
		}
		start = (start + 1) % len(tail)
	}
	return out.String()
}

func (w *workspace) executable(program, cwd string) (string, error) {
	if program == "" || strings.ContainsRune(program, 0) {
		return "", fs.ErrInvalid
	}
	paths := searchPath
	if w.container != nil {
		paths = containerPath
	}
	if !strings.Contains(program, "/") {
		for _, d := range filepath.SplitList(paths) {
			p := filepath.Join(d, program)
			if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode()&0111 != 0 {
				return p, nil
			}
		}
		return "", fs.ErrNotExist
	}
	if !filepath.IsAbs(program) {
		program = filepath.Join(cwd, program)
	}
	p := filepath.Clean(program)
	if w.container != nil {
		return p, nil
	}
	for _, d := range filepath.SplitList(paths) {
		if strings.HasPrefix(p, d+"/") {
			return p, nil
		}
	}
	if _, err := w.relative(p); err != nil {
		return "", err
	}
	return p, nil
}

// Keep the group leader and all descendants in the same group. The filter
// denies setsid and setpgid. A shell may exit before its last pipe writer.
func stop(cmd *exec.Cmd) error {
	err := unix.Kill(-cmd.Process.Pid, unix.SIGKILL)
	if errors.Is(err, unix.ESRCH) {
		return os.ErrProcessDone
	}
	return err
}

func (w *workspace) run(ctx context.Context, c command, in io.Reader, out, stderr io.Writer, ready func() error) (result, error) {
	if c.Program == "" || c.FullAccess || c.Timeout < 0 {
		return result{}, fs.ErrPermission
	}
	for key := range c.Env {
		if !envKey.MatchString(key) {
			return result{}, fs.ErrInvalid
		}
	}
	for _, d := range c.Roots {
		// A single-task runner has one write domain. Never widen a narrower request.
		if filepath.Clean(d) != w.root.Name() {
			return result{}, fs.ErrPermission
		}
	}
	if c.Cwd == "" {
		c.Cwd = w.root.Name()
	}
	dir, err := w.relative(c.Cwd)
	if err != nil {
		return result{}, err
	}
	c.Program, err = w.executable(c.Program, c.Cwd)
	if err != nil {
		return result{}, err
	}
	if c.Timeout == 0 || c.Timeout > maxTime {
		c.Timeout = maxTime
	}
	limited, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	res, err := w.launch(limited, dir, c, in, out, stderr, ready)
	if ctx.Err() != nil {
		return res, ctx.Err()
	}
	if limited.Err() == context.DeadlineExceeded && res.Signal == "SIGKILL" {
		res.TimedOut = true
	}
	return res, err
}

// Pass open directories, not names that can be swapped for symlinks between
// validation and the child applying the policy. FD 3 closes on successful exec.
func (w *workspace) launch(ctx context.Context, dir string, c command, in io.Reader, out, stderr io.Writer, ready func() error) (result, error) {
	if w.container != nil {
		return w.container(ctx, filepath.Join(w.root.Name(), dir), c, in, out, stderr, ready)
	}
	base, err := w.root.Open(".")
	if err != nil {
		return result{}, err
	}
	defer base.Close()
	cwd, err := w.root.OpenFile(dir, unix.O_DIRECTORY|unix.O_PATH, 0)
	if err != nil {
		return result{}, err
	}
	defer cwd.Close()
	status, reply, err := os.Pipe()
	if err != nil {
		return result{}, err
	}
	defer status.Close()
	defer reply.Close()
	c.Home = w.root.Name()
	raw, err := json.Marshal(c)
	if err != nil {
		return result{}, err
	}
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "--child", string(raw))
	cmd.ExtraFiles = []*os.File{reply, base, cwd}
	cmd.Env = []string{}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.Cancel = func() error { return stop(cmd) }
	cmd.WaitDelay = 500 * time.Millisecond
	cmd.Stdin = in
	cmd.Stdout = out
	cmd.Stderr = stderr
	if err = cmd.Start(); err != nil {
		return result{}, err
	}
	reply.Close()
	msg, err := io.ReadAll(io.LimitReader(status, 4096))
	if err == nil && len(msg) > 0 {
		err = errors.New(string(msg))
	}
	if err == nil && ready != nil {
		err = ready()
	}
	if err != nil {
		_ = stop(cmd)
	}
	// Wait without reaping. This keeps the group ID reserved until after
	// cleanup and stops pipe-holding descendants as soon as the leader exits.
	var statusInfo unix.Siginfo
	for {
		e := unix.Waitid(unix.P_PID, cmd.Process.Pid, &statusInfo, unix.WEXITED|unix.WNOWAIT, nil)
		if errors.Is(e, unix.EINTR) {
			continue
		}
		if e == nil {
			_ = stop(cmd)
		} else if err == nil {
			err = fmt.Errorf("wait for command group: %w", e)
			_ = stop(cmd)
		}
		break
	}
	waited := cmd.Wait()
	if err != nil {
		return result{}, err
	}
	return commandResult(cmd, waited)
}

func commandResult(cmd *exec.Cmd, waited error) (result, error) {
	var exit *exec.ExitError
	if waited != nil && !errors.As(waited, &exit) && !errors.Is(waited, exec.ErrWaitDelay) {
		return result{}, waited
	}
	r := result{ExitCode: cmd.ProcessState.ExitCode()}
	if s := cmd.ProcessState.Sys().(syscall.WaitStatus); s.Signaled() {
		r.Signal = unix.SignalName(s.Signal())
		r.ExitCode = 128 + int(s.Signal())
	}
	return r, nil
}

func (w *workspace) execute(ctx context.Context, c command) (result, error) {
	var out, stderr capture
	res, err := w.run(ctx, c, nil, &out, &stderr, nil)
	res.Stdout, res.Stderr = out.String(), stderr.String()
	res.Truncated = out.truncated || stderr.truncated
	return res, err
}

func (w *workspace) probe(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var check command
	if w.container != nil {
		check = command{Program: "/bin/sh", Args: []string{"-c", ":"}}
	}
	res, err := w.launch(ctx, ".", check, nil, nil, os.Stderr, nil)
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("sandbox policy probe exited with %d", res.ExitCode)
	}
	return nil
}
