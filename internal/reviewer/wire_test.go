package reviewer

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/transcript"
)

func TestLegacyRequestBytes(t *testing.T) {
	for _, v := range []string{"v2", "v3"} {
		api := config.API{Model: "gpt-6-luna"}
		qs := questions
		if v == "v3" {
			cap := .35
			api.MaxDenyProbability = &cap
			qs = denialQuestions
		}
		s, _ := sessionInput(config.Config{API: api, Policy: config.Policy{StandingRules: []string{"Read only."}}}, []string{"/work"}, []transcript.Turn{{Role: "human-user", Text: "Inspect."}})
		_, payload := openaiDecisions{}.request(api, proposal{input: s, root: "root", name: "read_file", arguments: json.RawMessage(`{"args":{"Path":"note"}}`), questions: qs})
		b, _ := json.Marshal(payload)
		want, err := os.ReadFile("testdata/" + v + ".json")
		if err != nil || string(want) != string(b) {
			t.Fatalf("%s request changed: %v", v, err)
		}
	}
}
