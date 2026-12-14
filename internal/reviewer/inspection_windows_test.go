package reviewer

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestInspectionWindowsDirectoryIdentity(t *testing.T) {
	// Go folds the Kelvin sign to K, but NTFS can store both names.
	base := t.TempDir()
	k, kelvin := filepath.Join(base, "K"), filepath.Join(base, "\u212a")
	if err := os.Mkdir(k, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(kelvin, 0700); os.IsExist(err) {
		t.Skip("filesystem equates K and the Kelvin sign")
	} else if err != nil {
		t.Fatal(err)
	}
	if inside(k, filepath.Join(kelvin, "file")) {
		t.Fatal("matched distinct directory identities")
	}
}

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
		s, data, err := (fileRequest{path: path, limit: 10}).read()
		if err != nil || string(data) != "abcdef" || !(Result{snapshots: []snapshot{s}}).InspectionFresh() {
			t.Fatalf("%q: data %q, err %v", path, data, err)
		}
	}
}

func TestInspectionWindowsCaseSensitive(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("fsutil.exe", "file", "setCaseSensitiveInfo", base, "enable").CombinedOutput(); err != nil {
		t.Skipf("cannot enable case sensitivity: %v %s", err, out)
	}
	repo, other := filepath.Join(base, "Repo"), filepath.Join(base, "repo")
	for _, dir := range []string{repo, other} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "file"), []byte(dir), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, scope := range []string{"scratch", "allowedRoot", "workspace"} {
		i := inspection{}
		switch scope {
		case "scratch":
			i.scratch = repo
		case "allowedRoot":
			i.limits.AllowedRoots, i.workspaces = []string{repo}, []string{base}
		case "workspace":
			i.limits.AllowedRoots, i.workspaces = []string{base}, []string{repo}
		}
		for _, path := range []string{other, filepath.Join(other, "file")} {
			if _, ok := i.resolve(path); ok {
				t.Errorf("%s: accepted case sibling %q", scope, path)
			}
		}
	}
	// A request may have been resolved before the directory became case-sensitive.
	if _, data, err := (fileRequest{path: filepath.Join(other, "file"), limit: 10}).read(); err == nil || len(data) != 0 {
		t.Error("read through a case-sensitive ancestor")
	}
	for _, name := range []string{"File", "file"} {
		path := filepath.Join(base, name)
		if err := os.WriteFile(path, []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"File", "FILE"} {
		if _, data, err := (fileRequest{path: filepath.Join(base, name), limit: 10}).read(); err == nil || len(data) != 0 {
			t.Errorf("opened %q in a case-sensitive directory", name)
		}
	}
}
