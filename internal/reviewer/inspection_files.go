package reviewer

import (
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/ariga39/agy-approve-for-me/internal/pathutil"
)

type fileRequest struct {
	path           string
	offset         int64
	limit, entries int
}

type snapshot struct {
	request   fileRequest
	info      os.FileInfo
	digest    [32]byte
	truncated bool
}

func inside(root, path string) bool {
	root = filepath.FromSlash(root)
	if !pathutil.Absolute(root) || filepath.Clean(root) != root {
		return false
	}
	rel, err := filepath.Rel(root, path)
	if err != nil || !filepath.IsLocal(rel) {
		return false
	}
	if rel != "." {
		path = filepath.Clean(strings.TrimSuffix(path, rel))
	}
	return sameDirectory(root, path)
}

func (i *inspection) resolve(name string) (string, bool) {
	if !pathutil.Valid(name) || strings.HasPrefix(name, "//") || strings.HasPrefix(name, `\\`) || strings.HasPrefix(name, "~") {
		return "", false
	}
	for part := range strings.SplitSeq(filepath.ToSlash(name), "/") {
		if part == ".." {
			return "", false
		}
	}
	path := filepath.FromSlash(name)
	if !filepath.IsAbs(path) {
		if !pathutil.Absolute(i.cwd) || filepath.Clean(i.cwd) != filepath.FromSlash(i.cwd) {
			return "", false
		}
		path = filepath.Join(i.cwd, path)
	}
	path = filepath.Clean(path)
	if inside(i.scratch, path) {
		return path, true
	}
	for _, trusted := range i.limits.AllowedRoots {
		if inside(trusted, path) {
			for _, workspace := range i.workspaces {
				if inside(workspace, path) {
					return path, true
				}
			}
		}
	}
	return "", false
}

func (q fileRequest) open() (*os.File, os.FileInfo, error) {
	parent, leaf := filepath.Split(q.path)
	root, err := pinDirectory(filepath.Clean(parent))
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	if leaf == "" {
		leaf = "."
	}
	before, err := root.Lstat(leaf)
	if err != nil || !ordinary(before) || (q.entries > 0 && !before.IsDir()) || (q.entries == 0 && !before.Mode().IsRegular()) {
		return nil, nil, os.ErrPermission
	}
	file, err := root.OpenFile(leaf, os.O_RDONLY|nonblock, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err != nil || !os.SameFile(before, info) || !localFile(file) || info.Mode().IsRegular() && !singleLink(file, info) {
		file.Close()
		return nil, nil, os.ErrPermission
	}
	return file, info, nil
}

type entry struct {
	Name      string `json:"name"`
	Directory bool   `json:"directory"`
}

func (q fileRequest) read() (snapshot, []byte, error) {
	f, info, err := q.open()
	if err != nil {
		return snapshot{}, nil, err
	}
	defer f.Close()
	s := snapshot{request: q, info: info}
	var data []byte
	if q.entries > 0 {
		items, err := f.ReadDir(q.entries + 1)
		if err != nil && err != io.EOF {
			return s, nil, err
		}
		names := make([]entry, 0, min(q.entries, len(items)))
		for _, item := range items[:min(q.entries, len(items))] {
			if !utf8.ValidString(item.Name()) {
				return s, nil, os.ErrInvalid
			}
			names = append(names, entry{item.Name(), item.IsDir()})
		}
		s.truncated = len(items) > q.entries
		data, _ = json.Marshal(names)
		if len(data) > q.limit {
			return s, nil, os.ErrInvalid
		}
	} else {
		if q.offset > info.Size() {
			return s, nil, os.ErrInvalid
		}
		data = make([]byte, min(int64(q.limit), info.Size()-q.offset))
		if _, err := f.ReadAt(data, q.offset); err != nil {
			return s, nil, err
		}
		s.truncated = int64(len(data)) < info.Size()-q.offset
	}
	s.digest = sha256.Sum256(data)
	return s, data, nil
}

// InspectionFresh reopens each exact range or listing from its original path.
func (r Result) InspectionFresh() bool {
	for _, old := range r.snapshots {
		now, _, err := old.request.read()
		if err != nil || !os.SameFile(old.info, now.info) || old.info.Size() != now.info.Size() || !old.info.ModTime().Equal(now.info.ModTime()) || old.digest != now.digest || old.truncated != now.truncated {
			return false
		}
	}
	return true
}
