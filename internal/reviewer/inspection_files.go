package reviewer

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/ariga39/agy-approve-for-me/internal/pathutil"
)

type scopedPath struct {
	path, root string
	rootInfo   os.FileInfo
}

type fileRequest struct {
	scopedPath
	offset         int64
	limit, entries int
}

type snapshot struct {
	request   fileRequest
	target    string
	info      os.FileInfo
	digest    [32]byte
	truncated bool
}

func relativeTarget(root, target string) (string, bool) {
	rel, err := filepath.Rel(root, target)
	// Rel folds case on Windows. Compare the canonical names exactly.
	return rel, err == nil && filepath.IsLocal(rel) && filepath.Join(root, rel) == target
}

// Check network and extended paths before even probing the filesystem.
func (i *inspection) reportedPath(path string) bool {
	for _, root := range i.workspaces {
		if pathutil.WorkspaceAbsolute(root) {
			if rel, err := filepath.Rel(root, path); err == nil && filepath.IsLocal(rel) {
				return true
			}
		}
	}
	return false
}

func (i *inspection) resolve(name string) (scopedPath, bool) {
	// Prefer the narrow reported roots for snapshot rechecks. On macOS,
	// the per-user temp directory and /tmp are normally distinct.
	roots := append([]string{i.scratch}, i.workspaces...)
	temp := os.TempDir()
	roots = append(roots, temp)
	if runtime.GOOS != "windows" && temp != "/tmp" {
		roots = append(roots, "/tmp")
	}
	return i.resolveIn(name, roots)
}

func (i *inspection) resolveIn(name string, roots []string) (scopedPath, bool) {
	if strings.HasPrefix(name, "~") || runtime.GOOS != "windows" && (strings.HasPrefix(name, "//") || strings.HasPrefix(name, `\\`)) {
		return scopedPath{}, false
	}
	path := filepath.Clean(name)
	if !pathutil.WorkspaceAbsolute(name) {
		if !pathutil.Valid(name) || !pathutil.WorkspaceAbsolute(i.cwd) {
			return scopedPath{}, false
		}
		path = filepath.Join(i.cwd, path)
	}
	if strings.HasPrefix(path, `\\`) && !i.reportedPath(path) {
		return scopedPath{}, false
	}
	// Check the nearest existing ancestor for missing paths. Keep the original
	// path so freshness checks notice a link pointing to a different file.
	existing := path
	for {
		_, err := os.Lstat(existing)
		if !os.IsNotExist(err) || filepath.Dir(existing) == existing {
			break
		}
		existing = filepath.Dir(existing)
	}
	target, err := filepath.EvalSymlinks(existing)
	if err != nil {
		return scopedPath{}, false
	}
	for _, root := range roots {
		if !pathutil.WorkspaceAbsolute(root) {
			continue
		}
		evalRoot, err := filepath.EvalSymlinks(filepath.Clean(root))
		if err != nil {
			continue
		}
		if _, ok := relativeTarget(evalRoot, target); ok {
			info, err := os.Lstat(evalRoot)
			return scopedPath{path, evalRoot, info}, err == nil && info.IsDir()
		}
	}
	return scopedPath{}, false
}

type entry struct {
	Name      string `json:"name"`
	Directory bool   `json:"directory"`
}

func (q fileRequest) read() (snapshot, []byte, error) {
	root, err := os.OpenRoot(q.root)
	if err != nil {
		return snapshot{}, nil, err
	}
	defer root.Close()
	dir, err := root.Stat(".")
	if err != nil || !os.SameFile(q.rootInfo, dir) {
		return snapshot{}, nil, os.ErrInvalid
	}
	target, err := filepath.EvalSymlinks(q.path)
	if err != nil {
		return snapshot{}, nil, err
	}
	rel, ok := relativeTarget(q.root, target)
	if !ok {
		return snapshot{}, nil, os.ErrInvalid
	}
	// Reject special files before opening a potentially blocking FIFO.
	before, err := root.Stat(rel)
	if err != nil || (!before.Mode().IsRegular() && !before.IsDir()) {
		return snapshot{}, nil, os.ErrInvalid
	}
	f, err := root.OpenFile(rel, os.O_RDONLY|nonblock, 0)
	if err != nil {
		return snapshot{}, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !os.SameFile(before, info) {
		return snapshot{}, nil, os.ErrInvalid
	}
	s := snapshot{request: q, target: target, info: info}
	var data []byte
	if q.entries > 0 {
		if !info.IsDir() || q.limit < 2 {
			return s, nil, os.ErrInvalid
		}
		items, err := f.ReadDir(-1)
		if err != nil {
			return s, nil, err
		}
		slices.SortFunc(items, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
		data = []byte{'['}
		count := 0
		for _, item := range items {
			if !utf8.ValidString(item.Name()) {
				s.truncated = true
				continue
			}
			encoded, _ := json.Marshal(entry{item.Name(), item.IsDir()})
			if count > 0 {
				encoded = append([]byte{','}, encoded...)
			}
			if count == q.entries || len(data)+len(encoded)+1 > q.limit {
				s.truncated = true
				break
			}
			data = append(data, encoded...)
			count++
		}
		data = append(data, ']')
	} else {
		if !info.Mode().IsRegular() {
			return s, nil, os.ErrInvalid
		}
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
	if q.entries == 0 {
		if q.offset > 0 {
			for n := 0; n < 3 && len(data) > 0 && !utf8.RuneStart(data[0]); n++ {
				data = data[1:]
			}
		}
		if s.truncated {
			for j := max(0, len(data)-3); j < len(data); j++ {
				if !utf8.FullRune(data[j:]) {
					data = data[:j]
					break
				}
			}
		}
		if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
			return s, nil, os.ErrInvalid
		}
	}
	return s, data, nil
}

// InspectionFresh reopens each exact range or listing from its original path.
func (r Result) InspectionFresh() bool {
	for _, old := range r.snapshots {
		now, _, err := old.request.read()
		if err != nil || old.target != now.target || !os.SameFile(old.info, now.info) || old.info.Size() != now.info.Size() || !old.info.ModTime().Equal(now.info.ModTime()) || old.digest != now.digest || old.truncated != now.truncated {
			return false
		}
	}
	return true
}
