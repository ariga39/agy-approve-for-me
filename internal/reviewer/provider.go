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
	inspection        *inspection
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
	decode(config.API, proposal, []byte) ProviderOutcome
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
	case config.GoogleDecisions:
		return googleDecisions{}
	case config.OpenAIDecisions:
		return openaiDecisions{}
	case config.OpenRouterDecisions:
		return openrouterDecisions{}
	case config.OpenAIResponses:
		return openaiResponses{}
	}
	return nil
}

func reviewerTransport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.ForceAttemptHTTP2 = true
	t.IdleConnTimeout = 90 * time.Second
	t.MaxIdleConnsPerHost = 8
	return t
}

var client = http.Client{
	Transport:     reviewerTransport(),
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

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
	if api.ProviderName() == config.GoogleDecisions {
		req.Header.Set("x-goog-api-key", api.APIKey)
	} else {
		req.Header.Set("Authorization", "Bearer "+api.APIKey)
	}
	req.Header.Set("Content-Type", "application/json")
	if !canDispatch(ctx, time.Now(), latestStart) {
		return ProviderOutcome{Failure: ReviewerDeadline}
	}
	out := ProviderOutcome{Sent: true, Accounting: unknownUsage}
	out.Usage.CacheUnknown = api.ProviderName() == config.GoogleDecisions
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
	// Snapshot timeliness at EOF. Decoding and accounting may finish later.
	timely := canDispatch(ctx, time.Now(), time.Time{})
	if len(data) > MaxResponseBytes || strictjson.CheckFields(data, envelopeFields(api.ProviderName())) != nil {
		out.Failure = ReviewerInvalidResponse
		return out
	}
	var envelope struct {
		Usage   json.RawMessage
		Error   json.RawMessage
		Refusal json.RawMessage
	}
	if json.Unmarshal(data, &envelope) != nil {
		out.Failure = ReviewerInvalidResponse
		return out
	}
	billingFields := usageFields
	if api.ProviderName() == config.GoogleDecisions {
		billingFields = strictjson.Fields{"total_input_tokens": {}, "total_output_tokens": {}}
	}
	if strictjson.CheckFields(data, strictjson.Fields{"usage": billingFields}) == nil {
		out.Accounting = price(api, envelope.Usage)
	}
	if !timely {
		out.Failure = ReviewerDeadline
		return out
	}
	if envelope.Error != nil && string(envelope.Error) != "null" {
		out.Failure = ReviewerInvalidResponse
		return out
	}
	if (api.ProviderName() == config.GoogleDecisions || api.ProviderName() == config.OpenAIResponses) && envelope.Refusal != nil && string(envelope.Refusal) != "null" {
		out.Failure = ReviewerInvalidResponse
		return out
	}
	decoded := provider.decode(api, p, data)
	decoded.Accounting = out.Accounting
	decoded.Sent = true
	return decoded
}

// Ambiguous billing data leaves accounting unknown without invalidating a verdict.
var usageFields = strictjson.Fields{
	"cost": {}, "input_tokens": {}, "output_tokens": {}, "cached_tokens": {}, "cache_write_tokens": {},
	"input_tokens_details":  {"cached_tokens": {}, "cache_write_tokens": {}},
	"output_tokens_details": {"reasoning_tokens": {}},
}

// Only fields actually read by the selected adapter have wire semantics.
func envelopeFields(provider string) strictjson.Fields {
	fields := strictjson.Fields{"error": {}}
	if provider == config.GoogleDecisions || provider == config.OpenAIResponses {
		fields["refusal"] = strictjson.Fields{}
	}
	switch provider {
	case config.OpenAIResponses:
		part := strictjson.Fields{"type": {}, "text": {}, "refusal": {}}
		fields["status"] = strictjson.Fields{}
		fields["incomplete_details"] = strictjson.Fields{}
		fields["output"] = strictjson.Fields{"type": {}, "role": {}, "phase": {}, "status": {}, "content": part, "summary": part, "call_id": {}, "name": {}, "arguments": {}, "encrypted_content": {}, "refusal": {}}
	case config.OpenRouterDecisions, config.GoogleDecisions:
		fields["answers"] = strictjson.Fields{"*": {"type": {}, "noul": {}, "score": {}, "choice": {}, "refusal": {}, "probability": {}}}
	default:
		fields["answers"] = strictjson.Fields{"name": {}, "type": {}, "choice": {}, "score": {}, "probability": {}}
	}
	return fields
}

func transportFailure(ctx context.Context, err error) FailureClass {
	if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
		return ReviewerDeadline
	}
	return ReviewerTransport
}
