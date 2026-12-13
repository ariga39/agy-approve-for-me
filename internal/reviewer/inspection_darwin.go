package reviewer

import (
	"os"

	"golang.org/x/sys/unix"
)

func localFile(f *os.File) bool {
	var stat unix.Statfs_t
	return unix.Fstatfs(int(f.Fd()), &stat) == nil && stat.Flags&unix.MNT_LOCAL != 0
}
