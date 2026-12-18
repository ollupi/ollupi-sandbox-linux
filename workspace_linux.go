package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// One runner owns one private, existing task directory for its lifetime.
type workspace struct {
	root      *os.Root
	container func(context.Context, string, command, io.Reader, io.Writer, io.Writer, func() error) (result, error)
}

func openWorkspace(path string) (*workspace, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("workspace must be absolute")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	if resolved == "/" {
		return nil, fs.ErrPermission
	}
	r, err := os.OpenRoot(resolved)
	if err != nil {
		return nil, err
	}
	return &workspace{root: r}, nil
}

func (w *workspace) relative(path string) (string, error) {
	if !filepath.IsAbs(path) || strings.ContainsRune(path, 0) {
		return "", fs.ErrPermission
	}
	rel, err := filepath.Rel(w.root.Name(), path)
	if err != nil || !filepath.IsLocal(rel) {
		return "", fs.ErrPermission
	}
	return rel, nil
}

// Resolve existing components inside the root. A missing suffix is allowed
// for files about to be created. I/O always goes through os.Root again.
func (w *workspace) canonical(rel string) (string, error) {
	parts := strings.Split(rel, "/")
	dir := "."
	links := 0
	for len(parts) > 0 {
		next := filepath.Join(dir, parts[0])
		parts = parts[1:]
		if !filepath.IsLocal(next) {
			return "", fs.ErrPermission
		}
		st, err := w.root.Lstat(next)
		if errors.Is(err, fs.ErrNotExist) {
			dir = filepath.Join(append([]string{next}, parts...)...)
			break
		}
		if err != nil {
			return "", err
		}
		if st.Mode()&os.ModeSymlink == 0 {
			dir = next
			continue
		}
		links++
		if links > 40 {
			return "", fs.ErrPermission
		}
		target, err := w.root.Readlink(next)
		if err != nil {
			return "", err
		}
		if filepath.IsAbs(target) {
			return "", fs.ErrPermission
		}
		parts = append(strings.Split(target, "/"), parts...)
	}
	if !filepath.IsLocal(dir) {
		return "", fs.ErrPermission
	}
	return filepath.Join(w.root.Name(), dir), nil
}

type request struct {
	User, ID, Path, Other string
	Roots                 []string
	Data                  []byte
	Mode                  fs.FileMode
	Command               command
}

type fileInfo struct {
	Base        string
	Bytes       int64
	Permissions fs.FileMode
	Modified    time.Time
}

func info(f fs.FileInfo) fileInfo { return fileInfo{f.Name(), f.Size(), f.Mode(), f.ModTime()} }

func (w *workspace) write(rel string, data []byte, mode fs.FileMode) error {
	if rel == "." {
		return fs.ErrPermission
	}
	dir := filepath.Dir(rel)
	if err := w.root.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if st, err := w.root.Lstat(rel); err == nil {
		if !st.Mode().IsRegular() {
			return fs.ErrPermission
		}
		mode = st.Mode()
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// Never truncate a pre-existing hard link or follow a final symlink.
	tmp := filepath.Join(dir, ".write-"+rand.Text())
	f, err := w.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode.Perm()&0700)
	if err != nil {
		return err
	}
	defer w.root.Remove(tmp)
	_, err = f.Write(data)
	closed := f.Close()
	if err != nil {
		return err
	}
	if closed != nil {
		return closed
	}
	return w.root.Rename(tmp, rel)
}

func (w *workspace) dispatch(ctx context.Context, op string, q request) (any, error) {
	base := w.root.Name()
	switch op {
	case "open":
		summary := "Linux task sandbox. Workspace only, offline. No full access."
		if w.container != nil {
			summary = "Disposable Linux container. File tools operate in the workspace. Commands have the container user's permissions."
		}
		return map[string]any{"Roots": []string{base}, "Summary": summary, "Terminal": false, "CanEscalate": false}, nil
	case "close":
		return nil, nil
	case "run":
		return w.execute(ctx, q.Command)
	case "executable":
		if _, err := w.relative(q.Other); err != nil {
			return nil, err
		}
		return w.executable(q.Path, q.Other)
	case "folder":
		if q.Path == "." || !filepath.IsLocal(q.Path) || filepath.Base(q.Path) != q.Path {
			return nil, fs.ErrPermission
		}
		name := filepath.Join(".folders", q.Path)
		return filepath.Join(base, name), w.root.MkdirAll(name, 0700)
	}
	rel, err := w.relative(q.Path)
	if err != nil {
		return nil, err
	}
	switch op {
	case "canonical", "check", "checkRead", "checkWrite", "directory":
		p, err := w.canonical(rel)
		if err != nil {
			return nil, err
		}
		if op == "directory" || op == "check" {
			st, err := w.root.Stat(rel)
			if err != nil {
				return nil, err
			}
			if !st.IsDir() {
				return nil, unix.ENOTDIR
			}
		}
		if op == "checkWrite" {
			for _, dir := range q.Roots {
				sub, err := w.relative(dir)
				if err != nil {
					return nil, err
				}
				d, err := w.canonical(sub)
				if err != nil {
					return nil, err
				}
				if r, err := filepath.Rel(d, p); err == nil && filepath.IsLocal(r) {
					return nil, nil
				}
			}
			return nil, fs.ErrPermission
		}
		return p, nil
	case "stat":
		st, err := w.root.Stat(rel)
		if err != nil {
			return nil, err
		}
		return info(st), nil
	case "readDir":
		d, err := w.root.OpenFile(rel, unix.O_DIRECTORY|os.O_RDONLY, 0)
		if err != nil {
			return nil, err
		}
		defer d.Close()
		entries, err := d.ReadDir(10001)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		if len(entries) > 10000 {
			return nil, fmt.Errorf("directory exceeds 10000 entries")
		}
		files := make([]fileInfo, 0, len(entries))
		for _, e := range entries {
			st, err := w.root.Lstat(filepath.Join(rel, e.Name()))
			if err != nil {
				return nil, err
			}
			files = append(files, info(st))
		}
		return files, nil
	case "openFile":
		f, err := w.root.OpenFile(rel, os.O_RDONLY|unix.O_NONBLOCK, 0)
		if err != nil {
			return nil, err
		}
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() {
			f.Close()
			return nil, fs.ErrPermission
		}
		return f, nil
	case "writeFile":
		return nil, w.write(rel, q.Data, q.Mode)
	case "makeDir":
		return nil, w.root.Mkdir(rel, 0700)
	case "same":
		other, err := w.relative(q.Other)
		if err != nil {
			return nil, err
		}
		a, err := w.root.Stat(rel)
		if err != nil {
			return nil, err
		}
		b, err := w.root.Stat(other)
		if err != nil {
			return nil, err
		}
		return os.SameFile(a, b), nil
	case "move", "trash":
		if rel == "." {
			return nil, fs.ErrPermission
		}
		var dest string
		if op == "move" {
			dest, err = w.relative(q.Other)
			if err != nil || dest == "." {
				return nil, fs.ErrPermission
			}
		} else {
			if err := w.root.MkdirAll(".trash", 0700); err != nil {
				return nil, err
			}
			dest = filepath.Join(".trash", rand.Text()+"-"+filepath.Base(rel))
		}
		return nil, w.root.Rename(rel, dest)
	default:
		return nil, fmt.Errorf("unsupported workspace operation %q", op)
	}
}
