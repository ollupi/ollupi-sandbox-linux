//go:build harbor

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDisposableProfile(t *testing.T) {
	w, err := openWorkspace(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer w.root.Close()
	if err := enableContainer(w, false); err == nil || w.container != nil {
		t.Fatal("unsupervised profile allowed")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		if err := enableContainer(w, true); err == nil {
			t.Fatal("container profile enabled outside Docker")
		}
		return
	}
	if err := enableContainer(w, true); err != nil {
		t.Fatal(err)
	}
	if err := w.probe(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OLLUPI_API_KEY", "never-forward")
	t.Setenv("http_proxy", "http://example.invalid:8888")
	got, err := w.execute(t.Context(), command{Program: "sh", Args: []string{"-c", `test -z "$OLLUPI_API_KEY" && test "$http_proxy" = http://example.invalid:8888 && echo passed; (sleep 0.2; echo done > service.log) </dev/null >/dev/null 2>&1 &`}})
	if err != nil || got.ExitCode != 0 || got.Stdout != "passed\n" {
		t.Fatal(got, err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	for {
		data, _ := os.ReadFile(filepath.Join(w.root.Name(), "service.log"))
		if strings.TrimSpace(string(data)) == "done" {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("service was stopped after command returned")
		case <-time.After(time.Millisecond * 25):
		}
	}
	got, err = w.execute(t.Context(), command{Program: "sh", Args: []string{"-c", "sleep 10 & wait"}, Timeout: 150 * time.Millisecond})
	if err != nil || !got.TimedOut {
		t.Fatal(got, err)
	}
}
