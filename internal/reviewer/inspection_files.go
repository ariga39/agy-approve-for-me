package reviewer

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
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
	if !pathutil.Absolute(root) {
		return false
	}
	root, err := filepath.EvalSymlinks(filepath.Clean(root))
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(root, path)
	return err == nil && filepath.IsLocal(rel)
}

func (i *inspection) resolve(name string) (string, bool) {
	if !pathutil.Valid(name) || strings.HasPrefix(name, "//") || strings.HasPrefix(name, `\\`) || strings.HasPrefix(name, "~") {
		return "", false
	}
	path := filepath.Clean(name)
	if !filepath.IsAbs(path) {
		if !pathutil.Absolute(i.cwd) {
			return "", false
		}
		path = filepath.Join(i.cwd, path)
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
		return "", false
	}
	if inside(i.scratch, target) {
		return path, true
	}
	for _, workspace := range i.workspaces {
		if inside(workspace, target) {
			return path, true
		}
	}
	return "", false
}

type entry struct {
	Name      string `json:"name"`
	Directory bool   `json:"directory"`
}

func (q fileRequest) read() (snapshot, []byte, error) {
	info, err := os.Stat(q.path)
	if err != nil {
		return snapshot{}, nil, err
	}
	s := snapshot{request: q, info: info}
	var data []byte
	if q.entries > 0 {
		if !info.IsDir() || q.limit < 2 {
			return s, nil, os.ErrInvalid
		}
		items, err := os.ReadDir(q.path) // Sorted by name.
		if err != nil {
			return s, nil, err
		}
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
		f, err := os.Open(q.path)
		if err != nil {
			return s, nil, err
		}
		defer f.Close()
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
		if err != nil || !os.SameFile(old.info, now.info) || old.info.Size() != now.info.Size() || !old.info.ModTime().Equal(now.info.ModTime()) || old.digest != now.digest || old.truncated != now.truncated {
			return false
		}
	}
	return true
}
