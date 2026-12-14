package config

import (
	"bytes"
	"encoding/json"
	"net"
	"net/url"
	"strings"

	"github.com/ariga39/agy-approve-for-me/internal/strictjson"
)

const (
	OpenAIDecisions     = "openai-decisions"
	GoogleDecisions     = "google-decisions"
	OpenRouterDecisions = "openrouter-decisions"
	OpenAIResponses     = "openai-responses"
	AllowFloor          = "allow_floor"
	DenyCap             = "deny_cap"
	Verdict             = "verdict"
)

type API struct {
	BaseURL             string   `json:"baseUrl"`
	APIKey              string   `json:"apiKey"`
	Model               string   `json:"model"`
	Provider            string   `json:"provider,omitempty"`
	Mode                string   `json:"mode,omitempty"`
	TimeoutMs           int64    `json:"timeoutMs"`
	MinAllowProbability *float64 `json:"minAllowProbability,omitempty"`
	MaxDenyProbability  *float64 `json:"maxDenyProbability,omitempty"`
	ReasoningEffort     string   `json:"reasoningEffort,omitempty"`
	MaxOutputTokens     int      `json:"maxOutputTokens,omitempty"`
}

type Escalation struct {
	Enabled              bool     `json:"enabled"`
	Provider             string   `json:"provider,omitempty"`
	BaseURL              string   `json:"baseUrl,omitempty"`
	APIKey               string   `json:"apiKey,omitempty"`
	Model                string   `json:"model,omitempty"`
	TimeoutMs            int64    `json:"timeoutMs,omitempty"`
	MinRemainingBudgetMs int64    `json:"minRemainingBudgetMs,omitempty"`
	ReasoningEffort      string   `json:"reasoningEffort,omitempty"`
	MaxOutputTokens      int      `json:"maxOutputTokens,omitempty"`
	Above                float64  `json:"escalateAboveDenyProbability"`
	Below                float64  `json:"escalateBelowDenyProbability"`
	RiskAtLeast          *float64 `json:"escalateOnRiskAtLeast,omitempty"`
}

type Projection struct {
	API        `json:"api"`
	Escalation *Escalation `json:"escalation,omitempty"`
}

func (a API) ProviderName() string {
	if a.Provider == "" {
		return OpenAIDecisions
	}
	return a.Provider
}

func (a API) ModelName() string {
	if a.Model == "" && a.ProviderName() == OpenAIDecisions {
		return "gpt-6-luna"
	}
	return a.Model
}

func ValidModel(model string) bool {
	if len(model) == 0 || len(model) > 128 {
		return false
	}
	for i := 0; i < len(model); i++ {
		c := model[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '/' || c == '-' || c == '_' || c == ':') {
			return false
		}
	}
	return true
}

func (a API) EffectiveMode() string {
	if a.Mode != "" {
		return a.Mode
	}
	if a.Provider == OpenAIResponses {
		return Verdict
	}
	if a.MaxDenyProbability != nil {
		return DenyCap
	}
	return AllowFloor
}

func (a API) UsesV3Policy() bool { return a.EffectiveMode() != AllowFloor }

func connection(base, key, model string) bool {
	u, err := url.Parse(base)
	return err == nil && u.Hostname() != "" && u.User == nil && !u.ForceQuery && u.RawQuery == "" && !strings.Contains(base, "#") &&
		(u.Scheme == "https" || u.Scheme == "http" && (u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback())) &&
		strings.TrimSpace(key) != "" && strings.TrimSpace(key) != "REPLACE_ME" && ValidModel(model)
}

func responseOptions(effort string, tokens int) bool {
	switch effort {
	case "", "none", "minimal", "low", "medium":
		return tokens >= 64 && tokens <= 2048
	}
	return false
}

// Keep absent fields distinct from explicit null and empty strings.
func fields(raw json.RawMessage, dst any) (map[string]bool, error) {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return nil, invalid
	}
	present := make(map[string]bool, len(m))
	for k, v := range m {
		if bytes.Equal(v, []byte("null")) {
			return nil, invalid
		}
		present[strictjson.Fold(k)] = true
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(dst) != nil {
		return nil, invalid
	}
	return present, nil
}

func resolve(primary, secondary json.RawMessage) (Projection, error) {
	var p Projection
	a := &p.API
	keys, err := fields(primary, a)
	if err != nil {
		return p, invalid
	}
	if !keys["provider"] {
		a.Provider = OpenAIDecisions
	}
	if !keys["model"] && a.Provider == OpenAIDecisions {
		a.Model = "gpt-6-luna"
	}
	if a.Provider == GoogleDecisions && !keys["baseurl"] {
		a.BaseURL = "https://generativelanguage.googleapis.com/v1beta"
	}
	if !keys["mode"] {
		a.Mode = a.EffectiveMode()
	}
	if a.TimeoutMs <= 0 || !connection(a.BaseURL, a.APIKey, a.Model) {
		return p, invalid
	}
	switch a.Provider {
	case OpenAIDecisions, OpenRouterDecisions, GoogleDecisions:
		if keys["reasoningeffort"] || keys["maxoutputtokens"] {
			return p, invalid
		}
		switch a.Mode {
		case AllowFloor:
			if a.MinAllowProbability == nil {
				v := .85
				a.MinAllowProbability = &v
			}
			if a.MaxDenyProbability != nil || *a.MinAllowProbability <= 0 || *a.MinAllowProbability > 1 {
				return p, invalid
			}
		case DenyCap:
			if a.MaxDenyProbability == nil || a.MinAllowProbability != nil || *a.MaxDenyProbability <= 0 || *a.MaxDenyProbability >= 1 {
				return p, invalid
			}
		default:
			return p, invalid
		}
	case OpenAIResponses:
		if !keys["reasoningeffort"] {
			a.ReasoningEffort = "low"
		}
		if !keys["maxoutputtokens"] {
			a.MaxOutputTokens = 512
		}
		if a.Mode != Verdict || a.MinAllowProbability != nil || a.MaxDenyProbability != nil || !responseOptions(a.ReasoningEffort, a.MaxOutputTokens) {
			return p, invalid
		}
	default:
		return p, invalid
	}
	if secondary == nil {
		return p, nil
	}
	// Decode dormant fields for names and types only. Null is allowed
	// for inactive options, but enabled must always be a boolean.
	var toggle struct{ Enabled *bool }
	if json.Unmarshal(secondary, &toggle) != nil || toggle.Enabled == nil {
		return p, invalid
	}
	if !*toggle.Enabled {
		dec := json.NewDecoder(bytes.NewReader(secondary))
		dec.DisallowUnknownFields()
		if dec.Decode(&Escalation{}) != nil {
			return p, invalid
		}
		return p, nil
	}
	risk := 2.5
	e := &Escalation{RiskAtLeast: &risk, MinRemainingBudgetMs: 2000, ReasoningEffort: "low", MaxOutputTokens: 512}
	if _, err := fields(secondary, e); err != nil {
		return p, invalid
	}
	if a.Mode != DenyCap || e.Provider != OpenAIResponses || !connection(e.BaseURL, e.APIKey, e.Model) || !responseOptions(e.ReasoningEffort, e.MaxOutputTokens) {
		return p, invalid
	}
	if e.TimeoutMs <= 0 || e.MinRemainingBudgetMs < 500 || e.MinRemainingBudgetMs > min(e.TimeoutMs, a.TimeoutMs, MaxBudgetMS) {
		return p, invalid
	}
	if e.Above <= 0 || e.Above > *a.MaxDenyProbability || *a.MaxDenyProbability >= e.Below || e.Below >= 1 {
		return p, invalid
	}
	if *e.RiskAtLeast <= 0 || *e.RiskAtLeast > 2.5 {
		return p, invalid
	}
	p.Escalation = e
	return p, nil
}
