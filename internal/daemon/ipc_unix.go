//go:build !windows

package daemon

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/evidence"
	"golang.org/x/sys/unix"
)

func detached() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setsid: true} }
func absent(err error) bool {
	return errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED)
}
func busy(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, os.ErrDeadlineExceeded)
}
func directOnly(dir string, info os.FileInfo) bool {
	return info.Mode().Perm() == 0500 || len(filepath.Join(dir, "daemon.sock")) >= len(unix.RawSockaddrUnix{}.Path)
}

func socket(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSocket == 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return nil, os.ErrPermission
	}
	return info, nil
}

func dial(home string, until time.Time) (conn, error) {
	if home == "" {
		return nil, os.ErrPermission
	}
	dir := filepath.Join(home, config.Dir)
	info, err := evidence.Stat(dir, evidence.ConfigDir)
	if err != nil || info.Mode().Perm() != 0700 {
		return nil, os.ErrPermission
	}
	path := filepath.Join(dir, "daemon.sock")
	info, err = socket(path)
	// A crash before chmod leaves a socket that only the locked listener may replace.
	if err == nil && info.Mode().Perm() != 0600 {
		return nil, syscall.ECONNREFUSED
	}
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Deadline: until}
	return d.Dial("unix", path)
}

type listener struct {
	ln   *net.UnixListener
	dir  *os.File
	path string
	info os.FileInfo
	once sync.Once
}

func listen(home string) (*listener, error) {
	if home == "" {
		return nil, os.ErrPermission
	}
	dir, info, err := evidence.Open(filepath.Join(home, config.Dir), evidence.ConfigDir)
	if err != nil {
		return nil, err
	}
	l := &listener{dir: dir, path: filepath.Join(dir.Name(), "daemon.sock")}
	ok := false
	defer func() {
		if !ok {
			l.Close()
		}
	}()
	if info.Mode().Perm() != 0700 {
		return nil, os.ErrPermission
	}
	// Hold the directory lock across stale socket cleanup, bind and unlink.
	if err := unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrAlreadyRunning
		}
		return nil, err
	}
	if _, err := socket(l.path); err == nil {
		if err := os.Remove(l.path); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	l.ln, err = net.ListenUnix("unix", &net.UnixAddr{Name: l.path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	l.ln.SetUnlinkOnClose(false)
	l.info, err = os.Lstat(l.path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(l.path, 0600); err != nil {
		return nil, err
	}
	ok = true
	return l, nil
}

func (l *listener) Accept() (conn, error) {
	c, err := l.ln.AcceptUnix()
	if errors.Is(err, net.ErrClosed) {
		return nil, os.ErrClosed
	}
	return c, err
}

func (l *listener) Close() error {
	l.once.Do(func() {
		if l.ln != nil {
			l.ln.Close()
			if now, err := os.Lstat(l.path); err == nil && l.info != nil && os.SameFile(now, l.info) {
				os.Remove(l.path)
			}
		}
		l.dir.Close()
	})
	return nil
}
