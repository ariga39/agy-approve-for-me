// Package evidence binds validation to the bytes consumed by a parser.
package evidence

import (
	"crypto/sha256"
	"hash"
	"io"
	"os"
)

type FileEvidence struct {
	Path     string
	Dev, Ino uint64
	Size     int64
	Mode     os.FileMode
	UID      uint32
	Security string
	SHA256   [sha256.Size]byte
}

type Kind int

const (
	Regular Kind = iota
	Config
	Audit
	Directory
	ConfigDir
	AuditDir
)

// Open validates the same handle that will supply the bytes.
func Open(path string, kind Kind) (*os.File, os.FileInfo, error) {
	f, err := open(path, kind)
	if err != nil {
		return nil, nil, err
	}
	info, _, err := inspect(f, kind)
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, info, nil
}

func Stat(path string, kind Kind) (os.FileInfo, error) {
	f, info, err := Open(path, kind)
	if err == nil {
		f.Close()
	}
	return info, err
}

type Reader struct {
	io.Reader
	file   *os.File
	info   os.FileInfo
	before FileEvidence
	kind   Kind
	digest hash.Hash
}

func Start(path string, kind Kind) (*Reader, error) {
	f, err := open(path, kind)
	if err != nil {
		return nil, err
	}
	info, v, err := inspect(f, kind)
	if err != nil {
		f.Close()
		return nil, err
	}
	h := sha256.New()
	return &Reader{io.TeeReader(f, h), f, info, v, kind, h}, nil
}

func (r *Reader) Close() error { return r.file.Close() }

// Reopen by name to detect replacement, retaining the digest of exactly
// the bytes consumed by the parser.
func (r *Reader) Finish() (FileEvidence, error) {
	f, err := open(r.file.Name(), r.kind)
	if err != nil {
		return FileEvidence{}, err
	}
	defer f.Close()
	info, v, err := inspect(f, r.kind)
	if err != nil || v != r.before || !info.ModTime().Equal(r.info.ModTime()) {
		return FileEvidence{}, os.ErrInvalid
	}
	copy(v.SHA256[:], r.digest.Sum(nil))
	return v, nil
}

func ReadFile(path string, limit int) ([]byte, FileEvidence, error) {
	r, err := Start(path, Regular)
	if err != nil {
		return nil, FileEvidence{}, err
	}
	defer r.Close()
	if r.info.Size() > int64(limit) {
		return nil, FileEvidence{}, os.ErrInvalid
	}
	data, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil || int64(len(data)) != r.info.Size() {
		return nil, FileEvidence{}, os.ErrInvalid
	}
	v, err := r.Finish()
	return data, v, err
}
