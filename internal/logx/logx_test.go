package logx

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRotateAndTail(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.log")
	r, err := Open(p, 50)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for i := 0; i < 10; i++ {
		if _, err := r.Write([]byte("0123456789 line\n")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(p + ".1"); err != nil {
		t.Fatal("the file should have been rotated")
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("log mode %v", st.Mode().Perm())
	}

	var b bytes.Buffer
	if _, err := Tail(&b, p, 2); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(b.String(), "\n"); n > 2 {
		t.Fatalf("tail printed %d lines", n)
	}
}

func TestFollow(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f.log")
	if err := os.WriteFile(p, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var b safeBuf
	off, _ := Tail(&b, p, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go func() {
		time.Sleep(700 * time.Millisecond)
		f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o600)
		f.WriteString("new line\n")
		f.Close()
	}()
	done := make(chan struct{})
	go func() { _ = Follow(ctx, &b, p, off); close(done) }()
	deadline := time.After(2500 * time.Millisecond)
	for !strings.Contains(b.String(), "new line") {
		select {
		case <-deadline:
			t.Fatalf("follow did not deliver the appended line; got %q", b.String())
		case <-time.After(50 * time.Millisecond):
		}
	}
	cancel()
	<-done
}
