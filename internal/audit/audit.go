package audit

import (
	"encoding/json"
	"os"
	"syscall"
	"time"
)

type Usage struct {
	Input  int64 `json:"input_tokens"`
	Cached int64 `json:"cached_tokens"`
}

// Never record arguments, response text or reasons.
func Append(path, stage, decision string, usage *Usage) error {
	f, e := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || info.Mode() != 0600 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return os.ErrPermission
	}
	return json.NewEncoder(f).Encode(struct {
		Time     time.Time `json:"time"`
		Stage    string    `json:"stage"`
		Decision string    `json:"decision"`
		*Usage
	}{time.Now().UTC(), stage, decision, usage})
}
