// Package evidence binds validation to the bytes consumed by a parser.
package evidence

import (
	"crypto/sha256"
	"hash"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

type FileEvidence struct {
	Path     string
	Dev, Ino uint64
	Size     int64
	Mode     os.FileMode
	UID      uint32
	SHA256   [sha256.Size]byte
}

type Kind int

const (
	Regular Kind = iota
	Config
	Audit
)

func SamePath(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.FromSlash(a), filepath.FromSlash(b))
	}
	return a == b
}

// Repeat the path walk, including security checks, and bind the result
// to the original handle. The transcript reader allows append-only growth.
func Recheck(f *os.File, kind Kind, before os.FileInfo) (os.FileInfo, error) {
	fresh, err := Open(f.Name(), kind)
	if err != nil {
		return nil, err
	}
	defer fresh.Close()
	info, err := fresh.Stat()
	if err != nil || !os.SameFile(before, info) || info.Mode() != before.Mode() {
		return nil, os.ErrInvalid
	}
	return info, nil
}

type Reader struct {
	io.Reader
	file   *os.File
	info   os.FileInfo
	digest hash.Hash
	kind   Kind
}

func Start(f *os.File, kind Kind) (*Reader, error) {
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, os.ErrPermission
	}
	h := sha256.New()
	return &Reader{io.TeeReader(f, h), f, info, h, kind}, nil
}

// Finish must follow a complete read. Reject replacement, truncation or
// permission changes during parsing without reopening the file for hashing.
func (r *Reader) Finish() (FileEvidence, error) {
	info, err := Recheck(r.file, r.kind, r.info)
	if err != nil || info.Size() != r.info.Size() || !info.ModTime().Equal(r.info.ModTime()) {
		return FileEvidence{}, os.ErrInvalid
	}
	v, err := identity(r.file, info)
	if err != nil {
		return FileEvidence{}, err
	}
	v.Path, v.Size, v.Mode = r.file.Name(), info.Size(), info.Mode()
	copy(v.SHA256[:], r.digest.Sum(nil))
	return v, nil
}

func ReadFile(path string, limit int) ([]byte, FileEvidence, error) {
	f, err := Open(path, Regular)
	if err != nil {
		return nil, FileEvidence{}, err
	}
	defer f.Close()
	r, err := Start(f, Regular)
	if err != nil || r.info.Size() > int64(limit) {
		return nil, FileEvidence{}, os.ErrInvalid
	}
	data, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil || int64(len(data)) != r.info.Size() {
		return nil, FileEvidence{}, os.ErrInvalid
	}
	v, err := r.Finish()
	return data, v, err
}
