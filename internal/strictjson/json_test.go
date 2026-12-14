package strictjson

import (
	"strings"
	"testing"
)

func TestSingleUnambiguousValue(t *testing.T) {
	for _, s := range []string{`{}`, `{"a":[1,{"a":2},null]}`, " [{\"x\":1},{\"x\":2}]\n"} {
		if err := Check([]byte(s)); err != nil {
			t.Fatal(s, err)
		}
	}
	for _, s := range []string{"", `{"K":1,"\u212A":0}`, `{"k":1,"K":0}`, `{"ſ":1,"s":0}`, `{"a":0,"A":1}`, `{"z":[{"a":1,"\u0061":1}]}`, `[1,]`, `{]`, `{}null`, `{}?`, "\xff"} {
		if Check([]byte(s)) == nil {
			t.Fatal("accepted", s)
		}
	}
}

func TestProtocolMapKeysAndDepth(t *testing.T) {
	check := func(raw string) error { return CheckProtocol([]byte(raw), "toolcall", "args") }
	if err := check(`{"ToolCall":{"ARGS":{"Name":"A","name":"B","items":[{"Accept":"a","accept":"b"}]}}}`); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{`{"toolCall":{"args":{"a":1,"a":2}}}`, `{"toolCall":{"args":{},"Args":{}}}`, `{"toolCall":{"name":"x","Name":"y"}}`, strings.Repeat("[", 10001) + strings.Repeat("]", 10001)} {
		if check(raw) == nil {
			t.Fatal("accepted ambiguous or over-depth input")
		}
	}
}
