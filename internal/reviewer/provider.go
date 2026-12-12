package reviewer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/strictjson"
)

const MaxResponseBytes = 1 << 20

type proposal struct {
	input, root, name string
	arguments         json.RawMessage
	questions         []map[string]any
}

func decisionsInput(api config.API, data string) string {
	if api.UsesV3Policy() {
		return denialRubric + "\n" + data
	}
	return rubric + "\n" + data
}

func (p proposal) state() string {
	name, _ := json.Marshal(p.name)
	return p.input + "\n" + `{"role":"proposed_function_call","name":` + string(name) + `,"arguments":` + string(p.arguments) + "}"
}

type Provider interface {
	request(config.API, proposal) (string, any)
	decode(config.API, []byte) ProviderOutcome
}

type Verdict struct {
	Decision string `json:"decision"`
	Category string `json:"reason_category"`
	Risk     string `json:"risk_level"`
}

// Only validated diagnostics leave a provider. Never propagate remote text.
type ProviderOutcome struct {
	Scores          *Scores
	Verdict         *Verdict
	Failure         FailureClass
	HTTPStatusClass string
	Sent            bool
	Accounting
}

func providerFor(name string) Provider {
	switch name {
	case config.OpenAIDecisions:
		return openaiDecisions{}
	case config.OpenRouterDecisions:
		return openrouterDecisions{}
	case config.OpenAIResponses:
		return openaiResponses{}
	}
	return nil
}

var client = http.Client{Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func canDispatch(ctx context.Context, now, latestStart time.Time) bool {
	end, ok := ctx.Deadline()
	return ctx.Err() == nil && (!ok || now.Before(end)) && (latestStart.IsZero() || !now.After(latestStart))
}

func send(ctx context.Context, api config.API, p proposal, latestStart time.Time) ProviderOutcome {
	provider := providerFor(api.ProviderName())
	if provider == nil {
		return ProviderOutcome{Failure: InvalidConfig}
	}
	path, payload := provider.request(api, p)
	body, err := json.Marshal(payload)
	if err != nil {
		return ProviderOutcome{Failure: InvalidInput}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(api.BaseURL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return ProviderOutcome{Failure: InvalidConfig}
	}
	req.Header.Set("Authorization", "Bearer "+api.APIKey)
	req.Header.Set("Content-Type", "application/json")
	if !canDispatch(ctx, time.Now(), latestStart) {
		return ProviderOutcome{Failure: ReviewerDeadline}
	}
	out := ProviderOutcome{Sent: true, Accounting: unknownUsage}
	resp, err := client.Do(req)
	if err != nil {
		out.Failure = transportFailure(ctx, err)
		return out
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode >= 100 && resp.StatusCode <= 599 {
			out.HTTPStatusClass = strconv.Itoa(resp.StatusCode/100) + "xx"
		}
		out.Failure = ReviewerHTTPStatus
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			out.Failure = ReviewerTransport
		}
		return out
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	if err != nil {
		out.Failure = transportFailure(ctx, err)
		return out
	}
	if len(data) > MaxResponseBytes || strictjson.CheckKeys(data, canonicalField) != nil {
		out.Failure = ReviewerInvalidResponse
		return out
	}
	var envelope struct {
		Usage json.RawMessage
		Error json.RawMessage
	}
	if json.Unmarshal(data, &envelope) != nil {
		out.Failure = ReviewerInvalidResponse
		return out
	}
	a, valid := price(api, envelope.Usage)
	out.Accounting = a
	if !valid || envelope.Error != nil && string(envelope.Error) != "null" {
		out.Failure = ReviewerInvalidResponse
		return out
	}
	out = provider.decode(api, data)
	out.Accounting = a
	out.Sent = true
	return out
}

// Unknown provider metadata may use its own naming convention. Fields
// consumed by the adapters must use the exact wire spelling.
func canonicalField(key, folded string) bool {
	switch folded {
	case "usage", "error", "answers", "name", "type", "choice", "score", "probability", "noul", "refusal",
		"status", "incomplete_details", "output", "role", "content", "text", "decision", "reason_category", "risk_level", "evidence", "source", "fact", "rationale",
		"input_tokens", "output_tokens", "input_tokens_details", "output_tokens_details", "cached_tokens", "cache_write_tokens", "reasoning_tokens", "cost":
		return key == folded
	}
	return true
}

func transportFailure(ctx context.Context, err error) FailureClass {
	if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
		return ReviewerDeadline
	}
	return ReviewerTransport
}
