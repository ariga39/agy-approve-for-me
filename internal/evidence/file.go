// Package evidence binds validation to the bytes consumed by a parser.
package evidence

import (
	"crypto/sha256"
	"hash"
	"io"
	"os"
	"syscall"
)

type FileEvidence struct {
	Path     string
	Dev, Ino uint64
	Size     int64
	Mode     os.FileMode
	UID      uint32
	SHA256   [sha256.Size]byte
}

// Trusted assumes the primary group has no other writers.
func Trusted(info os.FileInfo) bool {
	st := info.Sys().(*syscall.Stat_t)
	mode := info.Mode().Perm()
	return st.Uid == uint32(os.Getuid()) && mode&0002 == 0 && (mode&0020 == 0 || st.Gid == uint32(os.Getgid()))
}

type Reader struct {
	io.Reader
	file   *os.File
	info   os.FileInfo
	digest hash.Hash
}

func Start(f *os.File) (*Reader, error) {
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !Trusted(info) {
		return nil, os.ErrPermission
	}
	h := sha256.New()
	return &Reader{io.TeeReader(f, h), f, info, h}, nil
}

// Finish must follow a complete read. Reject replacement, truncation or
// permission changes during parsing without reopening the file for hashing.
func (r *Reader) Finish() (FileEvidence, error) {
	info, err := os.Lstat(r.file.Name())
	if err != nil || !os.SameFile(info, r.info) || !Trusted(info) || info.Mode() != r.info.Mode() || info.Size() != r.info.Size() || !info.ModTime().Equal(r.info.ModTime()) {
		return FileEvidence{}, os.ErrInvalid
	}
	st := info.Sys().(*syscall.Stat_t)
	v := FileEvidence{Path: r.file.Name(), Dev: uint64(st.Dev), Ino: uint64(st.Ino), Size: info.Size(), Mode: info.Mode(), UID: st.Uid}
	copy(v.SHA256[:], r.digest.Sum(nil))
	return v, nil
}

func ReadFile(path string, limit int) ([]byte, FileEvidence, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, FileEvidence{}, err
	}
	defer f.Close()
	r, err := Start(f)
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
