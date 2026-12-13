//go:build !windows

package daemon

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/hook"
)

func TestSocketOwnershipAndCleanup(t *testing.T) {
	home, _ := fixture(t)
	l, err := listen(home)
	must(t, err)
	defer l.Close()
	if info, err := socket(l.path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("socket permissions", err)
	}
	must(t, os.Remove(l.path))
	replacement, err := net.ListenUnix("unix", &net.UnixAddr{Name: l.path, Net: "unix"})
	must(t, err)
	defer replacement.Close()
	must(t, os.Chmod(l.path, 0600))
	l.Close()
	l.Close()
	connect(t, home).Close()
}

func TestSocketStaleAndUnsafe(t *testing.T) {
	home, input := fixture(t)
	dir := filepath.Join(home, config.Dir)
	path := filepath.Join(dir, "daemon.sock")
	must(t, os.WriteFile(path, []byte("unrelated"), 0600))
	if l, err := listen(home); err == nil {
		l.Close()
		t.Fatal("removed non-socket")
	}
	must(t, os.Remove(path))
	l, err := listen(home)
	must(t, err)
	must(t, l.ln.Close())
	must(t, l.dir.Close())
	next, err := listen(home)
	must(t, err)
	next.Close()
	must(t, os.Chmod(dir, 0500))
	defer os.Chmod(dir, 0700)
	start := time.Now()
	r := call(start, start.Add(hook.Budget), home, strings.NewReader(input), func(string) error { t.Fatal("spawn with read-only config directory"); return nil })
	if r.Decision() != "allow" {
		t.Fatal(r)
	}
}

func TestLongSocketPathUsesDirectMode(t *testing.T) {
	home, input := fixture(t)
	long := filepath.Join(filepath.Dir(home), strings.Repeat("h", 120)+filepath.Base(home))
	must(t, os.Rename(home, long))
	defer os.Rename(long, home)
	start := time.Now()
	r := call(start, start.Add(hook.Budget), long, strings.NewReader(input), func(string) error { t.Fatal("unusable socket path triggered launch"); return nil })
	if r.Decision() != "allow" || r.AuditFailed {
		t.Fatal(r)
	}
}
