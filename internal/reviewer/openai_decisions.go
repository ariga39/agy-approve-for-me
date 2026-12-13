package reviewer

import (
	"encoding/json"
	"slices"

	"github.com/ariga39/agy-approve-for-me/internal/config"
)

type openaiDecisions struct{}

func (openaiDecisions) request(a config.API, p proposal) (string, any) {
	return "/decisions", map[string]any{
		"model": a.Model, "prompt_cache_key": "agy-approve-for-me:" + p.root,
		"input": []map[string]string{
			{"type": "message", "role": "user", "content": decisionsInput(a, p.input)},
			{"type": "function_call", "call_id": "proposed_call", "name": p.name, "arguments": string(p.arguments)},
		},
		"questions": p.questions,
	}
}

type answer struct {
	Name, Type, Choice string
	Probability, Score *float64
}

func ValidCategory(category string) bool {
	return slices.ContainsFunc(categories, func(c choice) bool { return c.Value == category })
}

func (openaiDecisions) decode(api config.API, p proposal, data []byte) ProviderOutcome {
	var result struct{ Answers []answer }
	if json.Unmarshal(data, &result) != nil {
		return ProviderOutcome{Failure: ReviewerInvalidResponse}
	}
	return decisions(api, result.Answers, p.inspection != nil)
}

func decisions(api config.API, answers []answer, inspect bool) ProviderOutcome {
	predicate := "allow_tool_call"
	if api.EffectiveMode() == config.DenyCap {
		predicate = "should_deny_tool_call"
	}
	expected := map[string]string{predicate: "predicate", "violates_user_restriction": "predicate", "risk_level": "score", "reason_category": "choice"}
	if inspect {
		expected["needs_inspection"] = "predicate"
	}
	if len(answers) != len(expected) {
		return ProviderOutcome{Failure: ReviewerInvalidResponse}
	}
	// Consume each expected name exactly once, even for refusals. An abstention
	// is valid only if the rest of the envelope is also well formed.
	refused := false
	var probability, violation, risk, needs *float64
	var category string

	for _, a := range answers {
		kind, ok := expected[a.Name]
		if !ok {
			return ProviderOutcome{Failure: ReviewerInvalidResponse}
		}
		delete(expected, a.Name)
		if a.Type == "refusal" {
			if a.Choice != "" || a.Score != nil || a.Probability != nil {
				return ProviderOutcome{Failure: ReviewerInvalidResponse}
			}
			refused = true
			continue
		}
		if a.Type != kind {
			return ProviderOutcome{Failure: ReviewerInvalidResponse}
		}
		switch kind {
		case "predicate":
			if a.Probability == nil || *a.Probability < 0 || *a.Probability > 1 {
				return ProviderOutcome{Failure: ReviewerInvalidResponse}
			}
			if a.Name == predicate {
				probability = a.Probability
			} else if a.Name == "needs_inspection" {
				needs = a.Probability
			} else {
				violation = a.Probability
			}
		case "score":
			risk = a.Score
			if risk == nil || *risk < 0 || *risk > 3 {
				return ProviderOutcome{Failure: ReviewerInvalidResponse}
			}
		case "choice":
			category = a.Choice
			if !ValidCategory(category) {
				return ProviderOutcome{Failure: ReviewerInvalidResponse}
			}
		}
	}
	if refused {
		return ProviderOutcome{Failure: ReviewerRefusal}
	}
	scores := &Scores{NeedsInspection: needs, Allow: *probability, Violation: *violation, Risk: *risk, Category: category}
	if api.EffectiveMode() == config.DenyCap {
		scores.Deny = probability
		scores.Allow = 1 - *probability
	}
	return ProviderOutcome{Scores: scores}
}
