//go:build !windows

package main

import (
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/config"
)

func TestAuditFIFOWithoutReader(t *testing.T) {
	f := setup(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected provider") })
	path := filepath.Join(f.home, config.Dir, "audit.jsonl")
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	invoke(t, f.home, f.input("update_steps", "{}"), "allow")
}

func makeDirLink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(link) })
}
