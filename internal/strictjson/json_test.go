package strictjson

import "testing"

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
