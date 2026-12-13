//go:build !windows

package evidence

import (
	"os"
	"path/filepath"
	"syscall"
)

// Trusted assumes the primary group has no other writers.
func Trusted(info os.FileInfo) bool {
	st := info.Sys().(*syscall.Stat_t)
	mode := info.Mode().Perm()
	return st.Uid == uint32(os.Getuid()) && mode&0002 == 0 && (mode&0020 == 0 || st.Gid == uint32(os.Getgid()))
}

func identity(f *os.File, info os.FileInfo) (FileEvidence, error) {
	st := info.Sys().(*syscall.Stat_t)
	if !Trusted(info) {
		return FileEvidence{}, os.ErrPermission
	}
	return FileEvidence{Dev: uint64(st.Dev), Ino: uint64(st.Ino), UID: st.Uid}, nil
}

func ValidatePath(path string) error { return nil }

func CheckDir(dir string) error {
	d, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !d.IsDir() || !Trusted(d) {
		return os.ErrPermission
	}
	return nil
}

func ensureParent(dir string) error {
	info, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		if err := ensureParent(filepath.Dir(dir)); err != nil {
			return err
		}
		if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
			return err
		}
		info, err = os.Lstat(dir)
	}
	if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return os.ErrPermission
	}
	return nil
}

func Open(path string, kind Kind) (*os.File, error) {
	dir := filepath.Dir(path)
	if kind == Config {
		d, err := os.Lstat(dir)
		if err != nil || !d.IsDir() || !Trusted(d) || d.Mode().Perm()&0077 != 0 {
			return nil, os.ErrPermission
		}
	}
	flags := os.O_RDONLY
	if kind == Audit {
		if err := ensureParent(dir); err != nil {
			return nil, err
		}
		flags = os.O_APPEND | os.O_CREATE | os.O_WRONLY
	}
	f, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !Trusted(info) ||
		kind == Config && info.Mode().Perm()&0177 != 0 || kind == Audit && info.Mode().Perm() != 0600 {
		f.Close()
		return nil, os.ErrPermission
	}
	return f, nil
}
