//go:build !windows

package reviewer

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestInspectionRejectsFIFO(t *testing.T) {
	i := inspectFixture(t)
	path := filepath.Join(i.cwd, "pipe")
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := (fileRequest{path: path, limit: 5}).read(); err == nil {
		t.Fatal("accepted FIFO")
	}
}

func TestInspectionSkipsNonUTF8Names(t *testing.T) {
	i := inspectFixture(t)
	if err := os.WriteFile(filepath.Join(i.cwd, "a\xff"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	snap, data, err := (fileRequest{path: i.cwd, entries: 1, limit: 128}).read()
	if err != nil || !snap.truncated || string(data) != `[{"name":"helper.js","directory":false}]` {
		t.Fatal(string(data), err)
	}
}
