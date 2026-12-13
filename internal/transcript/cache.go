package transcript

import (
	"bytes"
	"hash"
	"io"
	"os"
	"regexp"
	"slices"
	"sync"
)

type snapshot struct {
	LogEvidence
	path, role string
	patterns   []string
	consumed   int64
	humanBytes int
	digest     []byte
}

// Immutable snapshots, most recently read last. Never hold the lock during I/O.
var recent struct {
	sync.Mutex
	logs []snapshot
}

func resume(f *os.File, before os.FileInfo, role string, relays []*regexp.Regexp, h hash.Hash) (snapshot, error) {
	recent.Lock()
	var hit snapshot
	for _, log := range recent.logs {
		if log.path == f.Name() {
			hit = log
			break
		}
	}
	recent.Unlock()
	if hit.FileInfo == nil || hit.role != role || !os.SameFile(before, hit.FileInfo) ||
		before.Size() < hit.consumed || before.Size() == hit.consumed && !before.ModTime().Equal(hit.ModTime()) ||
		!slices.EqualFunc(hit.patterns, relays, func(s string, r *regexp.Regexp) bool { return s == r.String() }) {
		return snapshot{}, nil
	}
	// Reading the prefix also positions the validated handle for incremental parsing
	// and seeds the digest for the next snapshot. Metadata alone cannot prove append.
	if _, err := io.CopyN(h, f, hit.consumed); err != nil {
		return snapshot{}, ErrInvalid
	}
	if bytes.Equal(h.Sum(nil), hit.digest) {
		return hit, nil
	}
	h.Reset()
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return snapshot{}, ErrInvalid
	}
	return snapshot{}, nil
}

func remember(path, role string, relays []*regexp.Regexp, log LogEvidence, consumed int64, humanBytes int, h hash.Hash) {
	log.turns = slices.Clone(log.turns)
	entry := snapshot{LogEvidence: log, path: path, role: role, consumed: consumed, humanBytes: humanBytes, digest: h.Sum(nil)}
	for _, r := range relays {
		entry.patterns = append(entry.patterns, r.String())
	}
	recent.Lock()
	defer recent.Unlock()
	recent.logs = slices.DeleteFunc(recent.logs, func(s snapshot) bool { return s.path == path })
	if len(recent.logs) == 16 {
		recent.logs = slices.Delete(recent.logs, 0, 1)
	}
	recent.logs = append(recent.logs, entry)
}
