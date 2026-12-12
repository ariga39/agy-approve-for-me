package audit

import (
	"encoding/json"
	"math"
	"os"
	"strings"
	"syscall"
	"time"
)

type Usage struct {
	Input   int64 `json:"input_tokens"`
	Cached  int64 `json:"cached_tokens"`
	Written int64 `json:"cache_write_tokens"`
}

type metrics struct {
	Usage
	HitRate float64  `json:"cache_hit_rate"`
	Cost    *float64 `json:"estimated_cost_usd,omitempty"`
}

func (u *Usage) metrics(model string) *metrics {
	if u == nil {
		return nil
	}
	m := &metrics{Usage: *u}
	if u.Input > 0 {
		m.HitRate = math.Round(float64(u.Cached)*10000/float64(u.Input)) / 10000
	}
	m.Cost = u.EstimatedCostUSD(model)
	return m
}

// EstimatedCostUSD returns nil for models without a known rate.
func (u Usage) EstimatedCostUSD(model string) *float64 {
	if model == "gpt-6-luna" || strings.HasPrefix(model, "gpt-6-luna-") {
		uncached := max(0, u.Input-u.Cached-u.Written)
		cost := (float64(uncached)*0.10 + float64(u.Cached)*0.01 + float64(u.Written)*0.125) / 1_000_000
		return &cost
	}
	return nil
}

// Never record arguments, response text or reasons.
func Append(path, stage, decision string, start time.Time, model string, usage *Usage) error {
	f, e := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || info.Mode() != 0600 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return os.ErrPermission
	}
	now := time.Now()
	return json.NewEncoder(f).Encode(struct {
		Time     time.Time `json:"time"`
		Stage    string    `json:"stage"`
		Decision string    `json:"decision"`
		Latency  int64     `json:"latency_ms"`
		*metrics
	}{now.UTC(), stage, decision, now.Sub(start).Milliseconds(), usage.metrics(model)})
}
