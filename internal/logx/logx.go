// Package logx is the server's log file: a size-limited rotating writer, plus
// helpers to print the end of the file and follow it (hlko-server --log).
package logx

import (
	"context"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// Rotating appends to a file and, once it passes max bytes, moves it to
// path+".1" (replacing the previous backup) and starts a new one.
type Rotating struct {
	mu   sync.Mutex
	path string
	max  int64
	f    *os.File
	size int64
}

// Open opens (creating) the log file with mode 0600.
func Open(path string, max int64) (*Rotating, error) {
	r := &Rotating{path: path, max: max}
	if err := r.open(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *Rotating) open() error {
	f, err := os.OpenFile(r.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	r.f, r.size = f, st.Size()
	return nil
}

// Write implements io.Writer.
func (r *Rotating) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.size+int64(len(p)) > r.max && r.size > 0 {
		r.f.Close()
		_ = os.Rename(r.path, r.path+".1")
		if err := r.open(); err != nil {
			return 0, err
		}
	}
	n, err := r.f.Write(p)
	r.size += int64(n)
	return n, err
}

// Close closes the file.
func (r *Rotating) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.f.Close()
}

// Tail writes the last n lines of the file to w and returns the file size, to
// continue from with Follow.
func Tail(w io.Writer, path string, n int) (int64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	if len(b) > 0 {
		if _, err := io.WriteString(w, strings.Join(lines, "\n")+"\n"); err != nil {
			return 0, err
		}
	}
	return int64(len(b)), nil
}

// Follow copies new data appended after offset to w until ctx is cancelled.
// It copes with the file being rotated (it becomes smaller).
func Follow(ctx context.Context, w io.Writer, path string, offset int64) error {
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
		st, err := os.Stat(path)
		if err != nil {
			continue // briefly missing during rotation
		}
		if st.Size() < offset {
			offset = 0
		}
		if st.Size() == offset {
			continue
		}
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		if _, err := f.Seek(offset, io.SeekStart); err == nil {
			n, _ := io.Copy(w, f)
			offset += n
		}
		f.Close()
	}
}
