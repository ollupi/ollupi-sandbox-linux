package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "--child" {
		main()
		return
	}
	os.Exit(m.Run())
}

func fixture(t *testing.T) *workspace {
	t.Helper()
	w, err := openWorkspace(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.root.Close() })
	if err = w.probe(t.Context()); err != nil {
		t.Fatal(err)
	}
	return w
}

func TestPolicy(t *testing.T) {
	w := fixture(t)
	t.Setenv("OLLUPI_API_KEY", "test-secret")
	private := filepath.Join(t.TempDir(), "private")
	if err := os.WriteFile(private, []byte("protected"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(private, filepath.Join(w.root.Name(), "link")); err != nil {
		t.Fatal(err)
	}
	c := command{Program: "sh", Args: []string{"-c", `
 set -eu
 test -z "${OLLUPI_API_KEY:-}"
 echo hello > local
 cat local
 if cat "$OTHER" 2>/dev/null; then exit 10; fi
 if cat link 2>/dev/null; then exit 11; fi
 if echo changed > "$OTHER"; then exit 12; fi
 if echo changed > link; then exit 13; fi
 if cat /proc/self/environ 2>/dev/null; then exit 14; fi
 `}, Env: map[string]string{"OTHER": private}}
	got, err := w.execute(t.Context(), c)
	if err != nil || got.ExitCode != 0 || got.Stdout != "hello\n" {
		t.Fatalf("%+v %v", got, err)
	}
	if b, _ := os.ReadFile(private); string(b) != "protected" {
		t.Fatal("outside file changed")
	}
	for _, bad := range []command{{Program: "true", FullAccess: true}, {Program: "true", Cwd: "/"}, {Program: "true", Roots: []string{"/"}}, {Program: "true", Env: map[string]string{"X=1": "bad"}}} {
		if _, err := w.execute(t.Context(), bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestExec(t *testing.T) {
	w := fixture(t)
	c := command{Program: "sh", Args: []string{"-c", "head -c 1200000 /dev/zero; echo error >&2; exit 7"}}
	got, err := w.execute(t.Context(), c)
	if err != nil || !got.Truncated || len(got.Stdout) != maxOutput || got.Stderr != "error\n" || got.ExitCode != 7 {
		t.Fatalf("len=%d err=%v code=%d stderr=%q", len(got.Stdout), err, got.ExitCode, got.Stderr)
	}
	c.Args = []string{"-c", "sleep 10"}
	c.Timeout = 150 * time.Millisecond
	got, err = w.execute(t.Context(), c)
	if err != nil || !got.TimedOut || got.Signal != "SIGKILL" {
		t.Fatalf("%+v %v", got, err)
	}
	c.Args = []string{"-c", "(sleep 1; echo leak > leaked) & echo ok"}
	c.Timeout = 4 * time.Second
	got, err = w.execute(t.Context(), c)
	if err != nil || got.Stdout != "ok\n" || got.TimedOut {
		t.Fatalf("%+v %v", got, err)
	}
	time.Sleep(time.Second)
	if _, err := w.root.Stat("leaked"); !os.IsNotExist(err) {
		t.Fatal("left a process running")
	}
}

func TestFiles(t *testing.T) {
	w := fixture(t)
	base := w.root.Name()
	if err := os.Symlink(t.TempDir(), filepath.Join(base, "outside")); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/etc/passwd", base + "/../secret", base + "/outside/file", "relative"} {
		for _, op := range []string{"writeFile", "openFile", "checkRead", "canonical", "directory"} {
			if _, err := w.dispatch(t.Context(), op, request{Path: p, Mode: 0600}); err == nil {
				t.Errorf("accepted %s %s", op, p)
			}
		}
	}
	q := request{Path: base + "/dir/file", Mode: 0644, Data: []byte("abc"), Other: base + "/other"}
	for _, op := range []string{"writeFile", "stat", "openFile", "move"} {
		v, err := w.dispatch(t.Context(), op, q)
		if err != nil {
			t.Fatal(op, err)
		}
		if f, ok := v.(*os.File); ok {
			f.Close()
		}
	}
	if b, _ := w.root.ReadFile("other"); string(b) != "abc" {
		t.Fatal("lost file")
	}
	if _, err := w.dispatch(t.Context(), "trash", request{Path: q.Other}); err != nil {
		t.Fatal(err)
	}
}

const auth = "Bearer test"

func server(t *testing.T) string {
	w := fixture(t)
	a := &api{w: w, auth: sha256.Sum256([]byte(auth)), slots: make(chan struct{}, 4)}
	s := httptest.NewServer(a)
	t.Cleanup(func() { s.Close(); a.streams.Wait() })
	return s.URL + "/v1/workspaces/"
}
func TestIdentity(t *testing.T) {
	base := server(t)
	for _, tc := range []struct {
		token, id string
		status    int
	}{{"bad", "1", 401}, {auth, "1", 200}, {auth, "2", 422}} {
		raw, _ := json.Marshal(request{User: "alice", ID: tc.id})
		req, _ := http.NewRequest("POST", base+"open", bytes.NewReader(raw))
		req.Header.Set("Authorization", tc.token)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		if res.StatusCode != tc.status {
			t.Fatal(res.Status)
		}
	}
}

func TestStream(t *testing.T) {
	base := server(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, base+"start", &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {auth}}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	if err := wsjson.Write(ctx, conn, request{User: "a", ID: "1", Command: command{Program: "sh", Args: []string{"-c", "read x; echo got-$x"}}}); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"ready", "stdout", "exit"} {
		var f frame
		if err := wsjson.Read(ctx, conn, &f); err != nil || f.Kind != kind || f.Failure != nil {
			t.Fatalf("%s: %+v %v", kind, f, err)
		}
		if kind == "ready" {
			if err := wsjson.Write(ctx, conn, frame{Kind: "stdin", Data: []byte("ok\n")}); err != nil {
				t.Fatal(err)
			}
		}
		if kind == "stdout" && strings.TrimSpace(string(f.Data)) != "got-ok" {
			t.Fatal(string(f.Data))
		}
	}
}

func TestCancellationStopsChildren(t *testing.T) {
	w := fixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := w.execute(ctx, command{Program: "sh", Args: []string{"-c", "(sleep 1; echo leak > leaked) & echo ready > ready; wait"}})
		done <- err
	}()
	timeout := time.After(5 * time.Second)
	for {
		if _, err := w.root.Stat("ready"); err == nil {
			break
		}
		select {
		case <-timeout:
			t.Fatal("command never started")
		case err := <-done:
			t.Fatalf("early exit: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != context.Canceled {
			t.Fatalf("cancel: %v", err)
		}
	case <-timeout:
		t.Fatal("did not stop")
	}
	time.Sleep(time.Second)
	if _, err := w.root.Stat("leaked"); !os.IsNotExist(err) {
		t.Fatal("cancelled command left a child alive")
	}
}

func TestCaptureKeepsBothEnds(t *testing.T) {
	for _, size := range []int{0, maxOutput - 1, maxOutput, maxOutput + 1, 3*maxOutput + 91} {
		input := make([]byte, size)
		for i := range input {
			input[i] = byte('a' + i%23)
		}
		for _, chunk := range []int{1, 65533, 4 * maxOutput} {
			var c capture
			for pos := 0; pos < size; pos += chunk {
				part := input[pos:min(pos+chunk, size)]
				if n, err := c.Write(part); err != nil || n != len(part) {
					t.Fatal(n, err)
				}
			}
			want := string(input)
			if size > maxOutput {
				want = want[:maxOutput/2-len(cutMarker)] + cutMarker + want[size-maxOutput/2:]
			}
			if c.String() != want || c.truncated != (size > maxOutput) {
				t.Fatalf("size %d chunk %d", size, chunk)
			}
		}
	}
	var c capture
	c.Write([]byte(strings.Repeat("测试", maxOutput/3) + "final error"))
	if got := c.String(); strings.ContainsRune(got, '�') || !strings.HasSuffix(got, "final error") || !strings.HasPrefix(got, "测试") {
		t.Fatal("split a UTF-8 character or lost the diagnostic")
	}
}
