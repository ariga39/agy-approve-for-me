package reviewer

import "strings"

type Usage struct {
	Input   int64 `json:"input_tokens"`
	Cached  int64 `json:"cached_tokens"`
	Written int64 `json:"cache_write_tokens"`
}

func (u Usage) Valid() bool {
	return u.Input > 0 && u.Cached >= 0 && u.Written >= 0 && u.Cached <= u.Input && u.Written <= u.Input-u.Cached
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
