//go:build !windows

package reviewer

import (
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
