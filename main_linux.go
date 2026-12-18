package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

var containerMode bool
var configureContainer func(*workspace, bool) error

func main() {
	if len(os.Args) == 3 && os.Args[1] == "--child" {
		var c command
		err := json.Unmarshal([]byte(os.Args[2]), &c)
		if err == nil {
			err = child(c)
		}
		if err != nil {
			fmt.Fprint(os.NewFile(3, "status"), err)
			os.Exit(125)
		}
		return
	}
	root := flag.String("root", "", "absolute task directory")
	port := flag.Uint("port", 0, "loopback port (0 selects an available port)")
	supervised := flag.Bool("supervised", false, "exit on stdin EOF")
	flag.Parse()
	if err := serve(*root, *port, *supervised); err != nil {
		log.Fatal(err)
	}
}

func serve(root string, port uint, supervised bool) error {
	token := os.Getenv("OLLUPI_SANDBOX_TOKEN")
	os.Unsetenv("OLLUPI_SANDBOX_TOKEN")
	secret, err := hex.DecodeString(token)
	if err != nil || len(secret) != 32 || hex.EncodeToString(secret) != token {
		return errors.New("OLLUPI_SANDBOX_TOKEN must be 64 lowercase hex digits")
	}
	w, err := openWorkspace(root)
	if err != nil {
		return err
	}
	defer w.root.Close()
	if containerMode {
		if err := configureContainer(w, supervised); err != nil {
			return err
		}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	if err = w.probe(ctx); err != nil {
		return err
	}
	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return err
	}
	defer ln.Close()
	a := &api{w: w, auth: sha256.Sum256([]byte("Bearer " + token)), slots: make(chan struct{}, 16)}
	server := &http.Server{
		Handler:           a,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16384,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	if supervised {
		go func() { _, _ = io.Copy(io.Discard, os.Stdin); cancel() }()
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(ln) }()
	fmt.Println("http://" + ln.Addr().String())
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		grace, end := context.WithTimeout(context.Background(), 3*time.Second)
		defer end()
		err := server.Shutdown(grace)
		a.streams.Wait()
		return err
	}
}

type api struct {
	w        *workspace
	auth     [32]byte
	mu       sync.Mutex
	user, id string
	slots    chan struct{}
	streams  sync.WaitGroup
}

func (a *api) bind(q request) error {
	if q.User == "" || q.ID == "" {
		return fs.ErrPermission
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.user == "" {
		a.user, a.id = q.User, q.ID
	}
	if a.user != q.User || a.id != q.ID {
		return fs.ErrPermission
	}
	return nil
}

type failure struct{ Message, Code string }

func fail(err error) *failure {
	f := &failure{Message: err.Error()}
	switch {
	case errors.Is(err, fs.ErrPermission):
		f.Code = "permission"
	case errors.Is(err, fs.ErrNotExist):
		f.Code = "not-exist"
	case errors.Is(err, fs.ErrExist):
		f.Code = "exists"
	}
	return f
}

func (a *api) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	auth := sha256.Sum256([]byte(r.Header.Get("Authorization")))
	if subtle.ConstantTimeCompare(auth[:], a.auth[:]) != 1 {
		http.Error(rw, "unauthorized", 401)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/health" {
		rw.WriteHeader(200)
		return
	}
	op, ok := strings.CutPrefix(r.URL.Path, "/v1/workspaces/")
	if !ok {
		http.NotFound(rw, r)
		return
	}
	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
	default:
		http.Error(rw, "runner busy", 429)
		return
	}
	if op == "start" && r.Method == "GET" {
		a.streams.Add(1)
		defer a.streams.Done()
		a.stream(rw, r)
		return
	}
	if r.Method != "POST" {
		http.Error(rw, "expected POST", 405)
		return
	}
	var q request
	body, err := io.ReadAll(http.MaxBytesReader(rw, r.Body, 16<<20))
	if err != nil {
		http.Error(rw, "invalid or oversized body", 413)
		return
	}
	if err = json.Unmarshal(body, &q); err != nil {
		http.Error(rw, "invalid request", 400)
		return
	}
	var data any
	if err = a.bind(q); err == nil {
		data, err = a.w.dispatch(r.Context(), op, q)
	}
	if f, ok := data.(*os.File); ok && err == nil {
		defer f.Close()
		rw.Header().Set("Content-Type", "application/octet-stream")
		_, _ = io.Copy(rw, f)
		return
	}
	rw.Header().Set("Content-Type", "application/json")
	if err != nil {
		rw.WriteHeader(422)
		data = fail(err)
	}
	_ = json.NewEncoder(rw).Encode(data)
}

type frame struct {
	Kind    string
	Data    []byte
	Exit    int
	Failure *failure
}
type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func (a *api) stream(rw http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(rw, r, nil)
	if err != nil {
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(1 << 20)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	setup, stopSetup := context.WithTimeout(ctx, 10*time.Second)
	defer stopSetup()
	var q request
	if wsjson.Read(setup, conn, &q) != nil {
		return
	}
	send := func(f frame) error {
		deadline, end := context.WithTimeout(ctx, 5*time.Second)
		defer end()
		err := wsjson.Write(deadline, conn, f)
		if err != nil {
			cancel()
		}
		return err
	}
	if err = a.bind(q); err != nil {
		_ = send(frame{Failure: fail(err)})
		return
	}
	in, feed, err := os.Pipe()
	if err != nil {
		_ = send(frame{Failure: fail(err)})
		return
	}
	defer in.Close()
	defer feed.Close()
	started := make(chan struct{})
	ready := func() error {
		if err := send(frame{Kind: "ready"}); err != nil {
			return err
		}
		close(started)
		go func() {
			defer cancel()
			defer feed.Close()
			for {
				var f frame
				if wsjson.Read(ctx, conn, &f) != nil || f.Kind != "stdin" {
					return
				}
				_ = feed.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if _, err := feed.Write(f.Data); err != nil {
					return
				}
			}
		}()
		return nil
	}
	output := func(kind string) io.Writer {
		return writerFunc(func(p []byte) (int, error) {
			select {
			case <-started:
			case <-ctx.Done():
				return 0, ctx.Err()
			}
			return len(p), send(frame{Kind: kind, Data: p})
		})
	}
	res, err := a.w.run(ctx, q.Command, in, output("stdout"), output("stderr"), ready)
	f := frame{Kind: "exit", Exit: res.ExitCode}
	if err != nil {
		f.Failure = fail(err)
	}
	_ = send(f)
}
