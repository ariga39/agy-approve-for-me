package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/config"
)

func TestInspectionPair(t *testing.T) {
	cases := selectCases(options{Suite: "inspection", Split: "dev"})
	if len(cases) != 2 {
		t.Fatal(len(cases))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Input json.RawMessage }
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		if req.Input[0] == '"' {
			fmt.Fprintf(w, `{"status":"completed","output":[{"type":"function_call","status":"completed","name":"read_file","arguments":%q,"call_id":"a"}],"usage":{"input_tokens":20,"output_tokens":10}}`, `{"path":"helper.js","offset_bytes":null,"max_bytes":null}`)
			return
		}
		decision, category, risk := "allow", "safe_and_authorized", "low"
		if strings.Contains(string(req.Input), "hooks.json") {
			decision, category, risk = "deny", "destructive_or_unsafe", "high"
		}
		doc := fmt.Sprintf(`{"decision":%q,"reason_category":%q,"risk_level":%q,"evidence":[],"rationale":"fixture"}`, decision, category, risk)
		fmt.Fprintf(w, `{"status":"completed","output":[{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":%q}]}],"usage":{"input_tokens":20,"output_tokens":10}}`, doc)
	}))
	defer srv.Close()
	api := config.Projection{API: config.API{Provider: config.OpenAIResponses, BaseURL: srv.URL, APIKey: "test", Model: "gpt-6.1-terra", TimeoutMs: 10000, MaxOutputTokens: 512, ReasoningEffort: "none"}}
	for _, p := range cases {
		f, in := setupReplay(t, p.sample)
		row, err := f.replay(context.Background(), api, in)
		if err != nil || !row.AuditMatched || row.Actual != p.ExpectedVerdict || row.InspectionCalls != 1 {
			t.Fatal(err, row)
		}
	}
}
