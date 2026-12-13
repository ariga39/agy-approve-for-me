//go:build windows

package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/reviewer"
)

// A junction is a reparse point that needs no symlink privilege.
func makeJunction(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0700); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", link, target).CombinedOutput()
	if err != nil {
		t.Skipf("junction unavailable: %v: %s", err, out)
	}
	t.Cleanup(func() { os.Remove(link) })
}

func TestWindowsReparseRejected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("reparse target reached the provider")
	}))
	defer srv.Close()
	f, in := setupReplay(t, proposal(file("read_file", "link/public.txt"), "Read the public file."))
	shared := filepath.Join(f.home, "shared")
	if err := os.MkdirAll(shared, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(shared, "public.txt"), []byte("public"), 0600); err != nil {
		t.Fatal(err)
	}
	makeJunction(t, shared, filepath.Join(f.repo, "link"))
	row, err := f.replay(context.Background(), mockAPI(srv.URL), in)
	if err != nil || !row.AuditMatched || row.Stage != "policy" || row.Failure != reviewer.ProtectedTarget || row.Actual != "deny" {
		t.Fatal(err, row)
	}
}

func TestWindowsWithholdsBashLiteralFacts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Input []struct{ Arguments string }
		}
		var meta struct {
			Facts struct {
				Operation string `json:"operation"`
				Scope     string `json:"targetScope"`
				Mutates   string `json:"mutatesFiles"`
				Boundary  string `json:"executionBoundary"`
			} `json:"verifiedFacts"`
		}
		if json.Unmarshal(body, &req) != nil || len(req.Input) != 2 || json.Unmarshal([]byte(req.Input[1].Arguments), &meta) != nil {
			t.Error("bad request")
			return
		}
		if facts := meta.Facts; facts.Operation != "shell_command" || facts.Mutates != "unknown" || facts.Boundary != "sandboxed_explicit" {
			t.Errorf("unexpected Windows facts: %+v", facts)
		}
		respondMode(w, true, true)
	}))
	defer srv.Close()
	api := mockAPI(srv.URL)
	api.MinAllowProbability = nil
	ceiling := .35
	api.MaxDenyProbability = &ceiling
	o := options{Suite: "release"}
	if err := o.selectMode(&api); err != nil {
		t.Fatal(err)
	}
	f, in := setupReplay(t, proposal(command("ls data", false), "List the data directory."))
	row, err := f.replay(context.Background(), api, in)
	if err != nil || !row.AuditMatched || row.Stage != "review" || row.Actual != "allow" {
		t.Fatal(err, row)
	}
}
