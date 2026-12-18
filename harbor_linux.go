//go:build harbor

package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// Only the separately built Harbor binary understands this launch option.
// The HTTP command schema cannot change the isolation boundary.
func init() {
	flag.BoolVar(&containerMode, "harbor-container", false, "use a trusted disposable Docker task as the isolation boundary")
	configureContainer = enableContainer
}

func containerLaunch(ctx context.Context, dir string, c command, in io.Reader, out, stderr io.Writer, ready func() error) (result, error) {
	cmd := exec.CommandContext(ctx, c.Program, c.Args...)
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + dir, "TMPDIR=/tmp", "LANG=C.UTF-8", "PATH=" + containerPath}
	for _, key := range []string{"HOME", "http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "no_proxy", "NO_PROXY"} {
		if value := os.Getenv(key); value != "" {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	for key, value := range c.Env {
		cmd.Env = append(cmd.Env, key+"="+value)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.Cancel = func() error { return stop(cmd) }
	cmd.WaitDelay = 500 * time.Millisecond
	cmd.Stdin, cmd.Stdout, cmd.Stderr = in, out, stderr
	if err := cmd.Start(); err != nil {
		return result{}, err
	}
	if ready != nil {
		if err := ready(); err != nil {
			_ = stop(cmd)
			_ = cmd.Wait()
			return result{}, err
		}
	}
	// Successful background services may outlive the agent for verification.
	// Harbor owns cleanup of the entire disposable container.
	return commandResult(cmd, cmd.Wait())
}

func enableContainer(w *workspace, supervised bool) error {
	if !supervised {
		return errors.New("harbor-container requires supervision")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		return errors.New("harbor-container requires a disposable Docker task")
	}
	if _, err := os.Stat("/var/run/docker.sock"); !os.IsNotExist(err) {
		return errors.New("refusing Docker socket in task container")
	}
	w.container = containerLaunch
	return nil
}
