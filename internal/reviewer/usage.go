package reviewer

import (
	"encoding/json"
	"math"
	"strconv"

	"github.com/ariga39/agy-approve-for-me/internal/config"
)

type Usage struct {
	CacheUnknown bool  `json:"cache_unknown,omitempty"`
	Input        int64 `json:"input_tokens"`
	Cached       int64 `json:"cached_tokens"`
	Written      int64 `json:"cache_write_tokens"`
	Output       int64 `json:"output_tokens,omitempty"`
	Reasoning    int64 `json:"reasoning_tokens,omitempty"`
}

func (u Usage) Valid() bool {
	return u.Input >= 0 && u.Cached >= 0 && u.Written >= 0 && u.Cached <= u.Input && u.Written <= u.Input-u.Cached && u.Reasoning >= 0 && u.Reasoning <= u.Output
}

type Charges struct {
	ReportedUSD     *float64 `json:"reported_cost_usd,omitempty"`
	EstimatedUSD    *float64 `json:"estimated_cost_usd,omitempty"`
	TotalCostUSD    *float64 `json:"total_cost_usd,omitempty"`
	CostUnknown     bool     `json:"cost_unknown,omitempty"`
	UsageIncomplete bool     `json:"usage_incomplete,omitempty"`
}

type Accounting struct {
	Usage Usage
	Charges
}

func amount(v *float64) float64 {
	if v == nil {
		return 0
	}
	return *v
}

func subtotal(a, b *float64) *float64 {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	sum := *a + *b
	return &sum
}

func (c Charges) KnownUSD() float64 { return amount(c.ReportedUSD) + amount(c.EstimatedUSD) }

func (c *Charges) total() {
	c.TotalCostUSD = nil
	if !c.CostUnknown {
		v := c.KnownUSD()
		c.TotalCostUSD = &v
	}
}

func (u *Usage) add(v Usage) bool {
	next := Usage{CacheUnknown: u.CacheUnknown || v.CacheUnknown, Input: u.Input + v.Input, Cached: u.Cached + v.Cached, Written: u.Written + v.Written, Output: u.Output + v.Output, Reasoning: u.Reasoning + v.Reasoning}
	if !next.Valid() {
		return false
	}
	*u = next
	return true
}

// Add combines already-priced requests, including partial charges on failure.
func (a *Accounting) Add(b Accounting) {
	a.UsageIncomplete = a.UsageIncomplete || b.UsageIncomplete
	a.CostUnknown = a.CostUnknown || b.CostUnknown
	if !a.Usage.add(b.Usage) {
		a.UsageIncomplete = true
		a.CostUnknown = true
	}
	reported, estimated := subtotal(a.ReportedUSD, b.ReportedUSD), subtotal(a.EstimatedUSD, b.EstimatedUSD)
	if math.IsInf(amount(reported)+amount(estimated), 0) {
		a.CostUnknown = true
	} else {
		a.ReportedUSD, a.EstimatedUSD = reported, estimated
	}
	a.total()
}

func estimate(provider, model string, u Usage) (float64, bool) {
	in := float64(u.Input - u.Cached - u.Written)
	switch {
	case provider == config.GoogleDecisions && model == "gemini-decision-1":
		return float64(u.Input) * .10 / 1e6, true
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

// Null and omitted counters are both absent.
type counter struct {
	value   int64
	present bool
}

func (n *counter) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		*n = counter{}
		return nil
	}
	value, err := strconv.ParseInt(string(data), 10, 64)
	n.value, n.present = value, true
	return err
}

// Billing errors never change a security verdict. Keep any independent reported subtotal.
func price(api config.API, raw json.RawMessage) Accounting {
	if api.ProviderName() == config.GoogleDecisions {
		return googlePrice(api, raw)
	}
	if raw == nil {
		return unknownUsage
	}
	// A counter's UnmarshalJSON can stop decoding before a later cost field.
	var billing struct {
		Cost json.RawMessage `json:"cost"`
	}
	if json.Unmarshal(raw, &billing) != nil {
		return unknownUsage
	}
	var a Accounting
	if billing.Cost != nil && string(billing.Cost) != "null" {
		if json.Unmarshal(billing.Cost, &a.ReportedUSD) != nil || a.ReportedUSD == nil || *a.ReportedUSD < 0 {
			a.ReportedUSD = nil
			a.CostUnknown = true
		}
	}

	var wire struct {
		Input   counter `json:"input_tokens"`
		Output  counter `json:"output_tokens"`
		Cached  counter `json:"cached_tokens"`
		Written counter `json:"cache_write_tokens"`
		Details struct {
			Cached  counter `json:"cached_tokens"`
			Written counter `json:"cache_write_tokens"`
		} `json:"input_tokens_details"`
		Completion struct {
			Reasoning counter `json:"reasoning_tokens"`
		} `json:"output_tokens_details"`
	}
	err := json.Unmarshal(raw, &wire)
	provider := api.ProviderName()
	if !wire.Cached.present {
		wire.Cached = wire.Details.Cached
	}
	if !wire.Written.present {
		wire.Written = wire.Details.Written
	}
	a.Usage = Usage{Input: wire.Input.value, Output: wire.Output.value, Cached: wire.Cached.value, Written: wire.Written.value, Reasoning: wire.Completion.Reasoning.value}
	if err != nil || !wire.Input.present || provider == config.OpenAIResponses && !wire.Output.present || !a.Usage.Valid() ||
		wire.Details.Cached.present && a.Usage.Cached != wire.Details.Cached.value || wire.Details.Written.present && a.Usage.Written != wire.Details.Written.value {
		a.Usage = Usage{}
		a.CostUnknown = true
		a.UsageIncomplete = true
		return a
	}
	if a.ReportedUSD == nil && !a.CostUnknown {
		cost, ok := estimate(provider, api.Model, a.Usage)
		if ok {
			a.EstimatedUSD = &cost
		}
		a.CostUnknown = !ok
	}
	a.total()
	return a
}
