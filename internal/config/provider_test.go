package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/testhost"
)

const primary = `"api":{"baseUrl":"https://primary.test/v1","apiKey":"mock","timeoutMs":10000,"maxDenyProbability":0.35}`
const secondary = `"escalation":{"enabled":true,"provider":"openai-responses","baseUrl":"https://second.test/v1","apiKey":"other","model":"gpt-6.1-terra","timeoutMs":8000,"minRemainingBudgetMs":1500,"escalateAboveDenyProbability":0.05,"escalateBelowDenyProbability":0.85,"escalateOnRiskAtLeast":1.5}`
const policyFields = `"policy":{"maxUserHistoryBytes":1000}`

func TestProviderResolver(t *testing.T) {
	home := testhost.Home(t)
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
	google := strings.Replace(primary, `"baseUrl":"https://primary.test/v1"`, `"provider":"google-decisions","model":"gemini-decision-1"`, 1)
	standalone := "{" + google + "," + policyFields + "}"
	cascade := "{" + google + "," + secondary + "," + policyFields + "}"
	for _, data := range []string{standalone, cascade} {
		g := load(data, true, true)
		if g.Provider != GoogleDecisions || g.Mode != DenyCap || g.BaseURL != "https://generativelanguage.googleapis.com/v1beta" || (g.Escalation != nil) != (data == cascade) {
			t.Fatal("wrong Google defaults")
		}
	}
	floor := strings.Replace(standalone, `"maxDenyProbability":0.35`, `"mode":"allow_floor"`, 1)
	if load(floor, true, true).Mode != AllowFloor {
		t.Fatal("wrong Google polarity")
	}
	load(strings.Replace(cascade, `"maxDenyProbability":0.35`, `"mode":"allow_floor"`, 1), false, false)
	load(strings.Replace(cascade, OpenAIResponses, GoogleDecisions, 1), false, false)
	load(strings.Replace(standalone, `"model":"gemini-decision-1",`, "", 1), false, false)
	load(strings.Replace(standalone, "gemini-decision-1", " ", 1), false, false)
	load(strings.Replace(standalone, "gemini-decision-1", "gemini decision", 1), false, false)
	load(strings.Replace(standalone, "gemini-decision-1", "gemini\nmodel", 1), false, false)
	load(strings.Replace(standalone, "gemini-decision-1", strings.Repeat("a", 129), 1), false, false)
	load(strings.Replace(standalone, "gemini-decision-1", "vendor/model_v1.2:free", 1), true, true)
	load(strings.Replace(standalone, "mock", " ", 1), false, false)
	for _, field := range []string{`"mode":"verdict"`, `"mode":"allow_floor"`, `"reasoningEffort":"low"`, `"baseUrl":""`, `"baseUrl":"https://user@example.org"`, `"baseUrl":"https://example.org?key"`, `"baseUrl":"https://example.org#f"`} {
		load(strings.Replace(standalone, `"api":{`, `"api":{`+field+",", 1), false, false)
	}
	good := "{" + primary + "," + secondary + "," + policyFields + "}"
	for _, dormant := range []string{strings.Replace(secondary, "true", "false", 1), `"escalation":{"enabled":false,"timeoutMs":null,"apiKey":null,"model":null}`} {
		if load(strings.Replace(good, secondary, dormant, 1), true, true).Escalation != nil {
			t.Fatal("disabled endpoint retained")
		}
	}
	load(strings.Replace(good, "true", "null", 1), false, false)
	long := strings.NewReplacer("10000", "25000", "8000", "20000", "1500", "15000").Replace(good)
	extended := load(strings.Replace(long, policyFields, policyFields+`,"inspection":{"enabled":true,"hookBudgetMs":30000}`, 1), true, true)
	if err := extended.Validate(); err != nil {
		t.Fatal(err)
	}
	p := load(good, true, true)
	if !p.UsesV3Policy() || p.Mode != DenyCap || p.Provider != OpenAIDecisions || p.Escalation.ReasoningEffort != "low" || p.Escalation.MaxOutputTokens != 512 {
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
		{"kelvin primary", `"apiKey":"mock"`, `"apiKey":"mock","api\u212Aey":"x"`},
		{"kelvin secondary", `"apiKey":"other"`, `"apiKey":"other","api\u212Aey":"x"`},
		{"nonascii alias", "apiKey", `api\u212Aey`},
		{"missing cap", `"maxDenyProbability":0.35`, `"mode":"deny_cap"`},
		{"old mode", `"maxDenyProbability":0.35`, `"mode":"deny_ceiling","maxDenyProbability":0.35`},
		{"low zero", "0.05", "0"}, {"low over cap", "0.05", "0.351"}, {"high equals cap", "0.85", "0.35"}, {"high one", "0.85", "1"}, {"risk zero", "1.5", "0"}, {"risk three", "1.5", "3"}, {"budget short", "1500", "499"}, {"secondary short", "8000", "1499"}, {"primary short", "10000", "1499"},
		{"duplicate api", primary, primary + "," + primary}, {"case alias", `"apiKey":"mock"`, `"apiKey":"mock","APIKEY":"other"`}, {"escaped duplicate", `"escalateAboveDenyProbability":0.05`, `"escalateAboveDenyProbability":0.05,"escalateA\u0062oveDenyProbability":0.06`},
		{"duplicate policy", policyFields, `"policy":{"a":1,"a":2}`}, {"unknown primary", `"apiKey":"mock"`, `"apiKey":"mock","extra":1`},
		{"unknown secondary", `"enabled":true`, `"enabled":true,"other":1`}, {"null", secondary, `"escalation":null`}, {"missing enabled", `"enabled":true,`, ""}, {"disabled unknown", `"enabled":true`, `"enabled":false,"other":null`},
		{"user info", "primary.test", "user@primary.test"}, {"force query", "primary.test/v1", "primary.test/v1?"}, {"fragment", "second.test/v1", "second.test/v1#"}, {"http", "https://second", "http://second"},
		{"placeholder", `"mock"`, `" REPLACE_ME "`}, {"blank secondary", `"other"`, `" "`}, {"blank model", `"gpt-6.1-terra"`, `" "`}, {"unsafe secondary model", `"gpt-6.1-terra"`, `"gpt 6.1"`},
		{"provider null", `"apiKey":"mock"`, `"provider":null,"apiKey":"mock"`}, {"mode null", `"apiKey":"mock"`, `"mode":null,"apiKey":"mock"`},
		{"threshold conflict", `"apiKey":"mock"`, `"mode":"allow_floor","apiKey":"mock"`}, {"primary response field", `"apiKey":"mock"`, `"maxOutputTokens":512,"apiKey":"mock"`},
		{"primary legacy", `"maxDenyProbability":0.35`, `"minAllowProbability":0.85`}, {"secondary decisions", "openai-responses", "openai-decisions"},
		{"timeout zero", "8000", "0"}, {"no budget", "1500", "0"}, {"negative low", "0.05", "-0.01"}, {"inverted", "0.85", "0.03"}, {"risk null", "1.5", "null"}, {"risk range", "1.5", "3.1"},
		{"missing band", `"escalateBelowDenyProbability":0.85,`, ""}, {"effort null", `"enabled":true`, `"enabled":true,"reasoningEffort":null`}, {"output null", `"enabled":true`, `"enabled":true,"maxOutputTokens":null`},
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
	defaults := load(strings.NewReplacer(`"minRemainingBudgetMs":1500,`, "", `,"escalateOnRiskAtLeast":1.5`, "").Replace(good), true, true)
	if defaults.Escalation.MinRemainingBudgetMs != 2000 || *defaults.Escalation.RiskAtLeast != 2.5 {
		t.Fatal("wrong escalation defaults")
	}
	for _, change := range [][2]string{{"1500", "500"}, {"8000", "10001"}, {"8000", "9223372036854775807"}, {"0.05", "0.35"}, {"1.5", "2.5"}, {"apiKey", "APIKEY"}} {
		got := load(strings.Replace(good, change[0], change[1], 1), true, true)
		raw, err := json.Marshal(got)
		var child Projection
		if err != nil || json.Unmarshal(raw, &child) != nil || !reflect.DeepEqual(got, child) || child.Validate() != nil {
			t.Fatal(change)
		}
	}
	load(strings.NewReplacer("8000", "13000", "10000", "15000", "1500,", "12001,").Replace(good), false, true)
}

func TestProviderModes(t *testing.T) {
	for _, tc := range []struct{ fields, mode string }{
		{`"mode":"deny_cap"`, ""},
		{`"provider":"openai-decisions"`, AllowFloor},
		{`"provider":"openrouter-decisions","model":"example/model","mode":"deny_cap","maxDenyProbability":0.35`, DenyCap},
		{`"provider":"openai-responses","model":"gpt-6.1-terra"`, Verdict},
		{`"provider":"openai-responses","model":"m","maxOutputTokens":64,"reasoningEffort":"none"`, Verdict},
		{`"provider":"openai-responses","model":"m","maxOutputTokens":2048,"reasoningEffort":"medium"`, Verdict},
		{`"provider":"openai-responses","model":"m","maxOutputTokens":63`, ""},
		{`"provider":"openai-responses","model":"m","maxOutputTokens":2049`, ""},
		{`"provider":"openai-responses","model":"m","reasoningEffort":"high"`, ""},
		{`"provider":"openai-responses","model":"m","maxDenyProbability":0.1`, ""},
		{`"provider":"openai-responses","model":"m","minAllowProbability":0.9`, ""},
		{`"provider":"openai-responses","model":"m","mode":"deny_cap"`, ""},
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

func TestReasoningEffortDefaults(t *testing.T) {
	responses := strings.Replace(primary, `"maxDenyProbability":0.35`, `"provider":"openai-responses","model":"gpt-4o"`, 1)
	for _, effort := range []string{"low", ""} {
		for _, data := range []string{responses, primary + "," + secondary} {
			if effort == "" {
				data = strings.Replace(data, `"model":`, `"reasoningEffort":"","model":`, 1)
			}
			var c Config
			if err := decode(strings.NewReader("{"+data+"}"), &c, false); err != nil {
				t.Fatal(err)
			}
			got := c.API.ReasoningEffort
			if c.Escalation != nil {
				got = c.Escalation.ReasoningEffort
			}
			if got != effort {
				t.Errorf("got %q, want %q", got, effort)
			}
		}
	}
}
