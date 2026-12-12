package reviewer

import (
	"encoding/json"

	"github.com/ariga39/agy-approve-for-me/internal/config"
)

type openrouterDecisions struct{}

func (openrouterDecisions) request(api config.API, p proposal) (string, any) {
	qs := map[string]any{}
	for _, q := range p.questions {
		kind := q["type"].(string)
		var criteria any
		switch kind {
		case "predicate":
			kind = "noul"
			criteria = map[string]string{"true": "Yes", "false": "No"}
		case "score":
			var levels []string
			for _, l := range q["levels"].([]map[string]string) {
				levels = append(levels, l["label"]+": "+l["description"])
			}
			criteria = levels
		case "choice":
			options := map[string]string{}
			for _, c := range q["choices"].([]choice) {
				options[c.Value] = c.Description
			}
			criteria = options
		}
		qs[q["name"].(string)] = map[string]any{"type": kind, "criteria": criteria, "instructions": q["instructions"]}
	}
	return "/decisions", map[string]any{"model": api.Model, "state": p.state(), "questions": qs}
}

func (openrouterDecisions) decode(api config.API, data []byte) ProviderOutcome {
	var result struct {
		Answers map[string]struct {
			Type, Choice string
			Noul, Score  *float64
		}
	}
	invalid := ProviderOutcome{Failure: ReviewerInvalidResponse}
	if json.Unmarshal(data, &result) != nil {
		return invalid
	}
	answers := make([]answer, 0, len(result.Answers))
	for name, a := range result.Answers {
		switch a.Type {
		case "noul":
			a.Type = "predicate"
		case "choice", "score", "refusal":
		default:
			return invalid
		}
		answers = append(answers, answer{Name: name, Type: a.Type, Choice: a.Choice, Probability: a.Noul, Score: a.Score})
	}
	return decisions(api, answers)
}
