package reviewer

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestInspectionWindowsMixedCase(t *testing.T) {
	i := inspectFixture(t)
	mixed := strings.ToLower(i.cwd)
	if mixed == i.cwd {
		mixed = strings.ToUpper(i.cwd)
	}
	i.cwd = mixed
	for _, name := range []string{"HELPER.JS", filepath.Join(mixed, "Helper.js")} {
		path, ok := i.resolve(name)
		if !ok {
			t.Fatal(name)
		}
		s, data, err := (fileRequest{scopedPath: path, limit: 10}).read()
		if err != nil || string(data) != "abcdef" || !(Result{snapshots: []snapshot{s}}).InspectionFresh() {
			t.Fatalf("%q: data %q, err %v", path.path, data, err)
		}
	}
}
