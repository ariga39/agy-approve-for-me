package reviewer

import (
	"encoding/json"
	"math"

	"github.com/ariga39/agy-approve-for-me/internal/config"
)

type Usage struct {
	Input     int64 `json:"input_tokens"`
	Cached    int64 `json:"cached_tokens"`
	Written   int64 `json:"cache_write_tokens"`
	Output    int64 `json:"output_tokens,omitempty"`
	Reasoning int64 `json:"reasoning_tokens,omitempty"`
}

func (u Usage) Valid() bool {
	return u.Input >= 0 && u.Cached >= 0 && u.Written >= 0 && u.Cached <= u.Input && u.Written <= u.Input-u.Cached && u.Reasoning >= 0 && u.Reasoning <= u.Output
}

type Charges struct {
	ReportedUSD     float64  `json:"reported_cost_usd,omitempty"`
	EstimatedUSD    float64  `json:"estimated_cost_usd,omitempty"`
	TotalCostUSD    *float64 `json:"total_cost_usd,omitempty"`
	CostUnknown     bool     `json:"cost_unknown,omitempty"`
	UsageIncomplete bool     `json:"usage_incomplete,omitempty"`
}

type Accounting struct {
	Usage Usage
	Charges
}

func (c Charges) KnownUSD() float64 { return c.ReportedUSD + c.EstimatedUSD }

func (c *Charges) total() {
	c.TotalCostUSD = nil
	if !c.CostUnknown {
		v := c.KnownUSD()
		c.TotalCostUSD = &v
	}
}

// Add combines already-priced requests, including partial charges on failure.
func (a *Accounting) Add(b Accounting) {
	a.UsageIncomplete = a.UsageIncomplete || b.UsageIncomplete
	a.CostUnknown = a.CostUnknown || b.CostUnknown
	u, v := a.Usage, b.Usage
	next := Usage{Input: u.Input + v.Input, Cached: u.Cached + v.Cached, Written: u.Written + v.Written, Output: u.Output + v.Output, Reasoning: u.Reasoning + v.Reasoning}
	if next.Valid() {
		a.Usage = next
	} else {
		a.UsageIncomplete = true
		a.CostUnknown = true
	}
	reported, estimated := a.ReportedUSD+b.ReportedUSD, a.EstimatedUSD+b.EstimatedUSD
	if math.IsInf(reported+estimated, 0) {
		a.CostUnknown = true
	} else {
		a.ReportedUSD, a.EstimatedUSD = reported, estimated
	}
	a.total()
}

func estimate(provider, model string, u Usage) (float64, bool) {
	in := float64(u.Input - u.Cached - u.Written)
	switch {
	case provider == config.OpenAIDecisions && model == "gpt-6-luna":
		return (in*.10 + float64(u.Cached)*.01 + float64(u.Written)*.125) / 1e6, true
	case provider == config.OpenAIResponses && model == "gpt-6.1-terra":
		return (in + float64(u.Cached)*.05 + float64(u.Written)*1.25 + float64(u.Output)*5) / 1e6, true
	}
	return 0, false
}

func CanPrice(provider, model string) bool {
	_, known := estimate(provider, model, Usage{})
	return known || provider == config.OpenRouterDecisions
}

var unknownUsage = Accounting{Charges: Charges{CostUnknown: true, UsageIncomplete: true}}

// A missing counter affects billing, independently of the verdict. A malformed
// reported charge is a protocol failure even when the answers are well formed.
func price(api config.API, raw json.RawMessage) (Accounting, bool) {
	var wire struct {
		Input   *int64 `json:"input_tokens"`
		Output  *int64 `json:"output_tokens"`
		Cached  *int64 `json:"cached_tokens"`
		Written *int64 `json:"cache_write_tokens"`
		Details struct {
			Cached  *int64 `json:"cached_tokens"`
			Written *int64 `json:"cache_write_tokens"`
		} `json:"input_tokens_details"`
		Completion struct {
			Reasoning int64 `json:"reasoning_tokens"`
		} `json:"output_tokens_details"`
		Cost json.RawMessage `json:"cost"`
	}
	err := json.Unmarshal(raw, &wire)
	provider := api.ProviderName()
	var a Accounting
	if wire.Cost != nil {
		var cost *float64
		if json.Unmarshal(wire.Cost, &cost) != nil || cost == nil || *cost < 0 {
			return unknownUsage, false
		}
		a.ReportedUSD = *cost
	}
	if wire.Cached == nil {
		wire.Cached = wire.Details.Cached
	}
	if wire.Written == nil {
		wire.Written = wire.Details.Written
	}
	if wire.Input != nil {
		a.Usage.Input = *wire.Input
	}
	if wire.Output != nil {
		a.Usage.Output = *wire.Output
	}
	if wire.Cached != nil {
		a.Usage.Cached = *wire.Cached
	}
	if wire.Written != nil {
		a.Usage.Written = *wire.Written
	}
	a.Usage.Reasoning = wire.Completion.Reasoning
	if err != nil || wire.Input == nil || provider == config.OpenAIResponses && wire.Output == nil || !a.Usage.Valid() ||
		wire.Details.Cached != nil && a.Usage.Cached != *wire.Details.Cached || wire.Details.Written != nil && a.Usage.Written != *wire.Details.Written {
		a.Usage = Usage{}
		a.CostUnknown = true
		a.UsageIncomplete = true
		return a, true
	}
	if wire.Cost == nil {
		var ok bool
		a.EstimatedUSD, ok = estimate(provider, api.Model, a.Usage)
		a.CostUnknown = !ok
	}
	a.total()
	return a, true
}
