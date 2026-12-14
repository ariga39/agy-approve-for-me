package reviewer

import (
	"encoding/json"
	"strings"

	"github.com/ariga39/agy-approve-for-me/internal/config"
)

type openrouterDecisions struct{ keyedDecisions }
type keyedDecisions struct{}

func (openrouterDecisions) request(api config.API, p proposal) (string, any) {
	qs := keyedQuestions(p, map[string]string{"true": "Yes", "false": "No"})
	return "/decisions", map[string]any{"model": api.Model, "state": decisionsInput(api, p.state()), "questions": qs}
}

func keyedQuestions(p proposal, predicate map[string]string) map[string]any {
	qs := map[string]any{}
	for _, q := range p.questions {
		kind := q["type"].(string)
		var criteria any
		switch kind {
		case "predicate":
			kind = "noul"
			criteria = predicate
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
	return qs
}

func (keyedDecisions) decode(api config.API, p proposal, data []byte) ProviderOutcome {
	var result struct {
		Answers map[string]map[string]json.RawMessage
	}
	invalid := ProviderOutcome{Failure: ReviewerInvalidResponse}
	if json.Unmarshal(data, &result) != nil {
		return invalid
	}
	answers := make([]answer, 0, len(result.Answers))
	for name, fields := range result.Answers {
		var a answer
		a.Name = name
		if json.Unmarshal(fields["type"], &a.Type) != nil {
			return invalid
		}
		for _, key := range []string{"noul", "score", "choice", "refusal"} {
			if fields[key] != nil && string(fields[key]) != "null" && key != a.Type {
				return invalid
			}
		}
		switch a.Type {
		case "noul":
			a.Type = "predicate"
			if json.Unmarshal(fields["noul"], &a.Probability) != nil {
				return invalid
			}
		case "choice":
			if json.Unmarshal(fields["choice"], &a.Choice) != nil {
				return invalid
			}
		case "score":
			if json.Unmarshal(fields["score"], &a.Score) != nil {
				return invalid
			}
		case "refusal":
			if raw := fields["refusal"]; raw != nil && string(raw) != "null" {
				var reason string
				if json.Unmarshal(raw, &reason) != nil || strings.TrimSpace(reason) == "" {
					return invalid
				}
			}
		default:
			return invalid
		}
		answers = append(answers, a)
	}
	return decisions(api, answers, p.inspection != nil)
}
