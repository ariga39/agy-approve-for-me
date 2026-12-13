package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestInspectionConfig(t *testing.T) {
	root, _ := json.Marshal(t.TempDir())
	enabled := `"enabled":true,"allowedRoots":[` + string(root) + `]`
	load := func(block string) (Config, error) {
		var c Config
		err := decode(strings.NewReader("{"+primary+","+secondary+`,"inspection":`+block+"}"), &c, true)
		return c, err
	}
	c, err := load("{" + enabled + "}")
	if err != nil || !c.Inspect() || c.ReviewerCapMS() != 12000 || c.Inspection.MaxRounds != 2 || c.Inspection.MaxCalls != 4 || c.Inspection.MaxBytesPerRead != 16384 || c.Inspection.MaxTotalBytes != 32768 || c.Inspection.MaxEntries != 100 {
		t.Fatal(err)
	}
	c, err = load(`{"enabled":false,"hookBudgetMs":30000}`)
	if err != nil || c.Inspect() || c.ReviewerCapMS() != 12000 {
		t.Fatal("disabled budget")
	}
	for _, field := range []string{`"maxRounds":4`, `"maxCalls":5`, `"maxEntries":101`, `"maxBytesPerRead":16385`, `"maxTotalBytes":32769`, `"maxRounds":0`, `"maxCalls":null`, `"hookBudgetMs":30001`, `"unknown":1`} {
		if _, err := load("{" + enabled + "," + field + "}"); err == nil {
			t.Error(field)
		}
	}
	for _, block := range []string{"null", "{}", `{"enabled":true}`, `{"enabled":true,"allowedRoots":["."]}`, `{"enabled":true,"allowedRoots":["//host/share"]}`} {
		if _, err := load(block); err == nil {
			t.Error(block)
		}
	}
}
