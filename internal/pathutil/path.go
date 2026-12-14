// Package pathutil handles ordinary native paths, independently of host file trust.
package pathutil

import (
	"path/filepath"
	"runtime"
	"strings"
)

func Fold(s string) string {
	if runtime.GOOS == "windows" {
		return strings.ToLower(s)
	}
	return s
}

func Equal(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.FromSlash(a), filepath.FromSlash(b))
	}
	return a == b
}

// Valid checks the original spelling before Clean can erase ambiguous components.
func Valid(path string) bool {
	if path == "" || strings.IndexByte(path, 0) >= 0 {
		return false
	}
	if runtime.GOOS != "windows" {
		return true
	}
	path = filepath.ToSlash(path)
	if strings.HasPrefix(path, "/") {
		return false
	}
	if len(path) >= 2 && path[1] == ':' {
		if !strings.HasPrefix(path[2:], "/") || !('a' <= path[0] && path[0] <= 'z' || 'A' <= path[0] && path[0] <= 'Z') {
			return false
		}
		path = path[2:]
	}
	for part := range strings.SplitSeq(path, "/") {
		if part == "." || part == ".." || part == "" {
			continue
		}
		if strings.ContainsAny(part, ":*?\"<>|") || strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return false
		}
		// IsLocal recognizes DOS devices. Check the stem even with an extension.
		stem, _, _ := strings.Cut(part, ".")
		if stem = strings.TrimRight(stem, " "); stem != "" && !filepath.IsLocal(stem) {
			return false
		}
	}
	return true
}

func Absolute(path string) bool {
	return filepath.IsAbs(path) && Valid(path)
}

// Workspace paths can use network shares and extended drive names.
func WorkspaceAbsolute(path string) bool {
	if runtime.GOOS == "windows" {
		path = filepath.ToSlash(path)
		if drive, ok := strings.CutPrefix(path, "//?/"); ok {
			return Absolute(drive)
		}
		if unc, ok := strings.CutPrefix(path, "//"); ok {
			server, rest, _ := strings.Cut(unc, "/")
			share, _, _ := strings.Cut(rest, "/")
			return server != "." && server != ".." && share != "" && share != "." && share != ".." && Valid(unc)
		}
	}
	return Absolute(path)
}

func Expand(home, path string) string {
	head, tail, _ := strings.Cut(filepath.ToSlash(path), "/")
	if head == "~" || runtime.GOOS == "windows" && strings.EqualFold(head, "%USERPROFILE%") {
		return filepath.Join(home, tail)
	}
	return filepath.FromSlash(path)
}
