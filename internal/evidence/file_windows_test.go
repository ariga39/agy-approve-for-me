package evidence

import (
	"crypto/sha256"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestEvidenceHandles(t *testing.T) {
	home := filepath.Join(t.TempDir(), "private")
	if err := MkdirPrivate(home); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, "settings.json")
	data := []byte("synthetic")
	for _, file := range []string{path, path + ".new"} {
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	_, before, err := ReadFile(path, 100)
	if err != nil || before.SHA256 != sha256.Sum256(data) {
		t.Fatal(err, before)
	}
	r, err := Start(path, Regular)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := io.ReadAll(r); err != nil {
		t.Fatal(err)
	}
	writer, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	writer.Close()
	// MoveFileEx cannot overwrite an open destination, even when the
	// reader shares delete access. Rotate the open file, then replace it.
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Finish(); err == nil {
		t.Fatal("accepted replacement")
	}
	_, after, err := ReadFile(path, 100)
	if err != nil || before.Ino == after.Ino || before.SHA256 != after.SHA256 {
		t.Fatal(err, after)
	}
	link := filepath.Join(t.TempDir(), "junction")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, home).CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	if _, err := Stat(link, Directory); err == nil {
		t.Fatal("trusted directory junction")
	}
	if _, _, err := ReadFile(filepath.Join(link, "settings.json"), 100); err != nil {
		t.Fatal("rejected parent junction", err)
	}
}
