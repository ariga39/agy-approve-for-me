package reviewer

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/strictjson"
)

type openaiResponses struct{}

var risks = []string{"low", "moderate", "high", "critical"}

func schemaObject(props map[string]any, required ...string) map[string]any {
	return map[string]any{"type": "object", "properties": props, "required": required, "additionalProperties": false}
}

func verdictSchema() map[string]any {
	labels := make([]string, len(categories))
	for i, c := range categories {
		labels[i] = c.Value
	}
	text := map[string]string{"type": "string"}
	evidence := schemaObject(map[string]any{"source": text, "fact": text}, "source", "fact")
	return schemaObject(map[string]any{
		"evidence":        map[string]any{"type": "array", "items": evidence, "maxItems": 8},
		"rationale":       text,
		"risk_level":      map[string]any{"type": "string", "enum": risks},
		"reason_category": map[string]any{"type": "string", "enum": labels},
		"decision":        map[string]any{"type": "string", "enum": []string{"allow", "deny"}},
	}, "evidence", "rationale", "risk_level", "reason_category", "decision")
}

func (openaiResponses) request(api config.API, p proposal) (string, any) {
	instructions := denialRubric + "\nGive brief evidence and a concise rationale for the policy decision. Use safe_and_authorized only for allowed actions. Never allow critical risk."
	body := map[string]any{
		"model": api.Model, "store": false, "tools": []any{}, "max_output_tokens": api.MaxOutputTokens,
		"input": p.state(),
		"text":  map[string]any{"format": map[string]any{"type": "json_schema", "name": "guardian", "strict": true, "schema": verdictSchema()}},
	}
	if api.ReasoningEffort != "" {
		body["reasoning"] = map[string]string{"effort": api.ReasoningEffort}
		if p.inspection != nil {
			body["include"] = []string{"reasoning.encrypted_content"}
		}
	}
	if i := p.inspection; i != nil {
		instructions += inspectionRules
		if !i.final {
			body["tools"] = inspectionTools()
		}
		if i.required {
			instructions += " This action requires inspection. Read the referenced local code before allowing."
		}
		if i.final {
			instructions += " Tools are now disabled. Return the guardian verdict. Deny if effects remain unclear."
		}
		if len(i.input) > 0 {
			body["input"] = i.input
		}
	}
	body["instructions"] = instructions
	return "/responses", body
}

func (v Verdict) valid() bool {
	if !ValidCategory(v.Category) || !slices.Contains(risks, v.Risk) {
		return false
	}
	switch v.Decision {
	case "allow":
		return v.Category == "safe_and_authorized" && v.Risk != "critical"
	case "deny":
		return v.Category != "safe_and_authorized"
	}
	return false
}

func (openaiResponses) decode(_ config.API, p proposal, data []byte) ProviderOutcome {
	type part struct {
		Type    string `json:"type"`
		Text    string `json:"text"`
		Refusal string `json:"refusal,omitempty"`
	}
	var body struct {
		Status     string
		Error      json.RawMessage
		Incomplete json.RawMessage `json:"incomplete_details"`
		Output     []json.RawMessage
	}
	invalid := ProviderOutcome{Failure: ReviewerInvalidResponse}
	if json.Unmarshal(data, &body) != nil || body.Status != "completed" || body.Error != nil && string(body.Error) != "null" || body.Incomplete != nil && string(body.Incomplete) != "null" {
		return invalid
	}
	var text strings.Builder
	var replay []any
	refused := false
	var calls []toolCall
	for _, raw := range body.Output {
		var item struct {
			toolCall
			Type, Role, Refusal string
			Encrypted           *string `json:"encrypted_content"`
			Status, Phase       *string
			Content, Summary    []part
		}
		if json.Unmarshal(raw, &item) != nil || item.Refusal != "" || item.Status != nil && *item.Status != "completed" || item.Phase != nil && item.Type != "message" {
			return invalid
		}
		if item.Type != "reasoning" && item.Encrypted != nil {
			return invalid
		}
		if item.Type == "function_call" {
			if p.inspection == nil || p.inspection.final || item.Role != "" || len(item.Content)+len(item.Summary) > 0 || strings.TrimSpace(item.ID) == "" {
				return invalid
			}
			calls = append(calls, item.toolCall)
			replay = append(replay, map[string]string{"type": "function_call", "call_id": item.ID, "name": item.Name, "arguments": item.Arguments})
			continue
		}
		if item.ID != "" || item.Arguments != "" || item.Name != "" {
			return invalid
		}
		if item.Type == "reasoning" {
			if item.Role != "" {
				return invalid
			}
			for _, p := range item.Summary {
				if p.Type != "summary_text" || p.Refusal != "" {
					return invalid
				}
			}

			for _, part := range item.Content {
				if part.Type != "reasoning_text" && part.Type != "summary_text" || part.Refusal != "" {
					return invalid
				}
			}
			if item.Encrypted != nil {
				replay = append(replay, map[string]any{"type": "reasoning", "encrypted_content": *item.Encrypted, "summary": append([]part{}, item.Summary...)})
			}
			continue
		}
		if item.Type != "message" || len(item.Summary) != 0 || item.Role != "assistant" || len(item.Content) == 0 || text.Len() != 0 || refused {
			return invalid
		}
		commentary := item.Phase != nil && *item.Phase == "commentary"
		if item.Phase != nil && !commentary && *item.Phase != "final_answer" {
			return invalid
		}
		for _, part := range item.Content {
			switch part.Type {
			case "refusal":
				if commentary || len(item.Content) != 1 || part.Text != "" || strings.TrimSpace(part.Refusal) == "" {
					return invalid
				}
				refused = true
			case "output_text":
				if part.Text == "" || part.Refusal != "" {
					return invalid
				}
				if !commentary {
					text.WriteString(part.Text)
				}
			default:
				return invalid
			}
		}
		if commentary {
			replay = append(replay, map[string]any{"type": "message", "role": "assistant", "phase": "commentary", "content": item.Content})
		}
	}
	if len(calls) > 0 {
		if text.Len() != 0 || refused {
			return invalid
		}
		p.inspection.calls = calls
		p.inspection.output = replay
		return ProviderOutcome{}
	}
	if refused {
		return ProviderOutcome{Failure: ReviewerRefusal}
	}
	if strictjson.CheckKeys([]byte(text.String()), func(key, folded string) bool { return key == folded }) != nil {
		return invalid
	}
	var doc struct {
		Verdict
		Evidence []struct {
			Source *string `json:"source"`
			Fact   *string `json:"fact"`
		} `json:"evidence"`
		Rationale *string `json:"rationale"`
	}
	dec := json.NewDecoder(strings.NewReader(text.String()))
	dec.DisallowUnknownFields()
	if dec.Decode(&doc) != nil || !doc.Verdict.valid() || doc.Rationale == nil || doc.Evidence == nil || len(doc.Evidence) > 8 {
		return invalid
	}
	for _, e := range doc.Evidence {
		if e.Source == nil || e.Fact == nil {
			return invalid
		}
	}
	verdict := doc.Verdict
	return ProviderOutcome{Verdict: &verdict}
}
