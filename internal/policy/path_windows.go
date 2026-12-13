package policy

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/ariga39/agy-approve-for-me/internal/pathutil"
	"golang.org/x/sys/windows"
)

// Follow ordinary junctions and symlinks. Ask Windows for the normalized
// DOS name so short names and junction targets use the same spelling.
func canonicalPath(path string) (string, error) {
	if !pathutil.Absolute(path) {
		return "", os.ErrInvalid
	}
	name, err := windows.UTF16PtrFromString(`\\?\` + filepath.Clean(path))
	if err != nil {
		return "", err
	}
	const share = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	h, err := windows.CreateFile(name, 0, share, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_PATH)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
		if err != nil {
			return "", err
		}
		if n >= uint32(len(buf)) {
			buf = make([]uint16, n+1)
			continue
		}
		// Strip only the OS-generated prefix, never one supplied by a tool.
		final := strings.TrimPrefix(windows.UTF16ToString(buf[:n]), `\\?\`)
		if !pathutil.Absolute(final) {
			return "", os.ErrInvalid
		}
		return final, nil
	}
}
