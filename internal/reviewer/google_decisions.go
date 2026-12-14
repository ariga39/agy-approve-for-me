package reviewer

import (
	"encoding/json"

	"github.com/ariga39/agy-approve-for-me/internal/config"
)

type googleDecisions struct{ keyedDecisions }

func (googleDecisions) request(api config.API, p proposal) (string, any) {
	qs := keyedQuestions(p, map[string]string{"true_description": "Yes", "false_description": "No"})
	return "/decisions", map[string]any{"model": api.Model, "input": decisionsInput(api, p.state()), "questions": qs}
}

func googlePrice(api config.API, raw json.RawMessage) Accounting {
	var wire struct {
		Input  counter `json:"total_input_tokens"`
		Output counter `json:"total_output_tokens"`
	}
	if json.Unmarshal(raw, &wire) != nil || !wire.Input.present || wire.Input.value < 0 || wire.Output.value < 0 {
		return Accounting{Usage: Usage{CacheUnknown: true}, Charges: unknownUsage.Charges}
	}
	a := Accounting{Usage: Usage{Input: wire.Input.value, Output: wire.Output.value, CacheUnknown: true}}
	cost, ok := estimate(api.ProviderName(), api.Model, a.Usage)
	if ok {
		a.EstimatedUSD = &cost
	}
	a.CostUnknown = !ok
	a.total()
	return a
}
