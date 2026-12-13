//go:build !windows

package evidence

import (
	"os"
	"path/filepath"
	"syscall"
)

func open(path string, kind Kind) (*os.File, error) {
	flags := syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	if kind == Audit {
		flags |= os.O_APPEND | os.O_CREATE | os.O_WRONLY
	}
	return os.OpenFile(path, flags, 0600)
}

// Trusted assumes the primary group has no other writers.
func Trusted(info os.FileInfo) bool {
	st := info.Sys().(*syscall.Stat_t)
	mode := info.Mode().Perm()
	return st.Uid == uint32(os.Getuid()) && mode&0002 == 0 && (mode&0020 == 0 || st.Gid == uint32(os.Getgid()))
}

func inspect(f *os.File, kind Kind) (os.FileInfo, FileEvidence, error) {
	info, err := f.Stat()
	if err != nil || !Trusted(info) {
		return nil, FileEvidence{}, os.ErrPermission
	}
	mode := info.Mode().Perm()
	if kind >= Directory {
		if !info.IsDir() || kind == ConfigDir && mode&0077 != 0 || kind == AuditDir && mode&0022 != 0 {
			return nil, FileEvidence{}, os.ErrPermission
		}
	} else if !info.Mode().IsRegular() || kind == Config && mode&0177 != 0 || kind == Audit && mode != 0600 {
		return nil, FileEvidence{}, os.ErrPermission
	}
	st := info.Sys().(*syscall.Stat_t)
	return info, FileEvidence{Path: f.Name(), Dev: uint64(st.Dev), Ino: uint64(st.Ino), Size: info.Size(), Mode: info.Mode(), UID: st.Uid}, nil
}

func MkdirPrivate(path string) error {
	return os.Mkdir(path, 0700)
}

func BrainPath(path string) (string, error) {
	return filepath.EvalSymlinks(path)
}
