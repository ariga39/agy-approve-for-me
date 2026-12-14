//go:build !windows

package reviewer

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const nonblock = syscall.O_NONBLOCK | syscall.O_NOCTTY

func sameDirectory(a, b string) bool { return a == b }

func ordinary(info os.FileInfo) bool { return info.Mode()&os.ModeSymlink == 0 }

// A hard link can otherwise disclose a file whose other name is outside the scope.
func singleLink(_ *os.File, info os.FileInfo) bool { return info.Sys().(*syscall.Stat_t).Nlink == 1 }

// Walk from / so no untrusted ancestor of a scope can redirect the root.
func pinDirectory(parent string) (pinned *os.Root, err error) {
	const volume = "/"
	root, err := os.OpenRoot(volume)
	if err != nil {
		return nil, err
	}
	defer func() {
		if pinned == nil {
			root.Close()
		}
	}()

	for part := range strings.SplitSeq(strings.TrimPrefix(parent, volume), string(filepath.Separator)) {
		if part == "" {
			continue
		}
		before, err := root.Lstat(part)
		if err != nil || !before.IsDir() || !ordinary(before) {
			return nil, os.ErrPermission
		}
		next, err := root.OpenRoot(part)
		if err != nil {
			return nil, err
		}
		root.Close()
		root = next
		actual, err := root.Stat(".")
		if err != nil || !os.SameFile(before, actual) {
			return nil, os.ErrPermission
		}
	}

	return root, nil
}
