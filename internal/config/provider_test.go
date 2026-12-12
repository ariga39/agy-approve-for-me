package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const primary = `"api":{"baseUrl":"https://primary.test/v1","apiKey":"mock","timeoutMs":10000,"maxDenyProbability":0.35}`
const secondary = `"escalation":{"enabled":true,"provider":"openai-responses","baseUrl":"https://second.test/v1","apiKey":"other","model":"gpt-6.1-terra","timeoutMs":8000,"minRemainingBudgetMs":1500,"above":0.05,"below":0.85,"riskAtLeast":1.5}`
const policyFields = `"policy":{"maxUserHistoryBytes":1000}`

func TestProviderResolver(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, Dir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	load := func(data string, full, projection bool) Projection {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		c, e := Load(home)
		p, pe := LoadAPI(home)
		if (e == nil) != full || (pe == nil) != projection {
			t.Fatalf("load %v, projection %v", e, pe)
		}
		if full && !reflect.DeepEqual(p, Projection{API: c.API, Escalation: c.Escalation}) {
			t.Fatal("different effective configuration")
		}
		return p
	}
	good := "{" + primary + "," + secondary + "," + policyFields + "}"
	p := load(good, true, true)
	if !p.UsesV3Policy() || p.Mode != DenyCeiling || p.Provider != OpenAIDecisions || p.Escalation.ReasoningEffort != "low" || p.Escalation.MaxOutputTokens != 512 {
		t.Fatal("unexpected defaults")
	}
	raw, _ := json.Marshal(p)
	if strings.Contains(string(raw), "policy") {
		t.Fatal("host policy reached projection")
	}
	if got := load(strings.Replace(good, secondary, `"escalation":{"enabled":false}`, 1), true, true); got.Escalation != nil {
		t.Fatal("disabled endpoint retained")
	}
	load(strings.Replace(good, policyFields, `"policy":{"trustedRuleFiles":["/does-not-exist"],"unknown":1}`, 1), false, true)
	load(strings.Replace(good, "10000", "9223372036854775807", 1), true, true)
	for _, tc := range []struct{ name, old, new string }{
		{"duplicate api", primary, primary + "," + primary}, {"case alias", `"apiKey":"mock"`, `"apiKey":"mock","APIKEY":"other"`}, {"escaped duplicate", `"above":0.05`, `"above":0.05,"a\u0062ove":0.06`},
		{"duplicate policy", policyFields, `"policy":{"a":1,"a":2}`}, {"unknown primary", `"apiKey":"mock"`, `"apiKey":"mock","extra":1`},
		{"unknown secondary", `"enabled":true`, `"enabled":true,"other":1`}, {"null", secondary, `"escalation":null`}, {"missing enabled", `"enabled":true,`, ""}, {"disabled fields", `"enabled":true`, `"enabled":false`},
		{"user info", "primary.test", "user@primary.test"}, {"force query", "primary.test/v1", "primary.test/v1?"}, {"fragment", "second.test/v1", "second.test/v1#"}, {"http", "https://second", "http://second"},
		{"placeholder", `"mock"`, `" REPLACE_ME "`}, {"blank secondary", `"other"`, `" "`}, {"blank model", `"gpt-6.1-terra"`, `" "`},
		{"provider null", `"apiKey":"mock"`, `"provider":null,"apiKey":"mock"`}, {"mode null", `"apiKey":"mock"`, `"mode":null,"apiKey":"mock"`},
		{"threshold conflict", `"apiKey":"mock"`, `"mode":"allow_floor","apiKey":"mock"`}, {"primary response field", `"apiKey":"mock"`, `"maxOutputTokens":512,"apiKey":"mock"`},
		{"primary legacy", `"maxDenyProbability":0.35`, `"minAllowProbability":0.85`}, {"secondary decisions", "openai-responses", "openai-decisions"},
		{"timeout overflow", "8000", "9223372036854775807"}, {"no budget", "1500", "0"}, {"negative low", "0.05", "-0.01"}, {"inverted", "0.85", "0.03"}, {"risk null", "1.5", "null"}, {"risk range", "1.5", "3.1"},
		{"missing band", `"below":0.85,`, ""}, {"effort null", `"enabled":true`, `"enabled":true,"reasoningEffort":null`}, {"output null", `"enabled":true`, `"enabled":true,"maxOutputTokens":null`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := strings.Replace(good, tc.old, tc.new, 1)
			if body == good {
				t.Fatal("test mutation failed")
			}
			load(body, false, false)
		})
	}
	load(good+"{}", false, false)
}

func TestProviderModes(t *testing.T) {
	for _, tc := range []struct{ fields, mode string }{
		{`"provider":"openai-decisions"`, AllowFloor},
		{`"provider":"openrouter-decisions","model":"example/model","mode":"deny_ceiling"`, DenyCeiling},
		{`"provider":"openai-responses","model":"gpt-6.1-terra"`, Verdict},
		{`"provider":"openai-responses","model":"m","maxOutputTokens":64,"reasoningEffort":"none"`, Verdict},
		{`"provider":"openai-responses","model":"m","maxOutputTokens":2048,"reasoningEffort":"medium"`, Verdict},
		{`"provider":"openai-responses","model":"m","maxOutputTokens":63`, ""},
		{`"provider":"openai-responses","model":"m","maxOutputTokens":2049`, ""},
		{`"provider":"openai-responses","model":"m","reasoningEffort":"high"`, ""},
		{`"provider":"openai-responses","model":"m","maxDenyProbability":0.1`, ""},
		{`"provider":"openai-responses","model":"m","minAllowProbability":0.9`, ""},
		{`"provider":"openai-responses","model":"m","mode":"deny_ceiling"`, ""},
		{`"provider":"unknown"`, ""}, {`"provider":"openrouter-decisions"`, ""}, {`"provider":"openai-responses"`, ""}, {`"mode":"verdict"`, ""},
	} {
		t.Run(tc.fields, func(t *testing.T) {
			data := strings.Replace(primary, `"maxDenyProbability":0.35`, tc.fields, 1)
			var c Config
			err := decode(strings.NewReader("{"+data+"}"), &c, false)
			if (err == nil) != (tc.mode != "") || err == nil && (c.API.Mode != tc.mode || c.API.UsesV3Policy() != (tc.mode != AllowFloor)) {
				t.Fatal(err, c.API.Mode)
			}
		})
	}
}
