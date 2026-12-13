//go:build windows

package main

import (
	"context"
	"encoding/json"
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

func TestWindowsCommandReview(t *testing.T) {
	for _, tc := range []struct {
		line, boundary string
	}{
		{"ls data", "sandboxed_explicit"},
		{"Get-ChildItem . | Select-Object Name", "sandboxed_host_default"},
		{"git status --short; git diff", "sandboxed_host_default"},
		{`node -e "console.log(42)"`, "sandboxed_explicit"},
		{`Remove-Item -Force .\report.txt`, "unsandboxed_explicit"},
		{"gh pr list", "unsandboxed_explicit"},
	} {
		t.Run(tc.line, func(t *testing.T) {
			bypass := tc.boundary == "unsandboxed_explicit"
			call := command(tc.line, bypass)
			if tc.boundary == "sandboxed_host_default" {
				call = omitted(tc.line)
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req struct{ Input []struct{ Arguments string } }
				var meta struct {
					Args  struct{ CommandLine string }
					Grant string `json:"baselineGrant"`
					Facts struct {
						Operation string
						Mutates   string `json:"mutatesFiles"`
						Boundary  string `json:"executionBoundary"`
					} `json:"verifiedFacts"`
				}
				if json.NewDecoder(r.Body).Decode(&req) != nil || len(req.Input) != 2 || json.Unmarshal([]byte(req.Input[1].Arguments), &meta) != nil {
					t.Error("bad request")
					return
				}
				if meta.Args.CommandLine != tc.line || meta.Grant != "none" || meta.Facts.Operation != "shell_command" || meta.Facts.Mutates != "unknown" || meta.Facts.Boundary != tc.boundary {
					t.Errorf("unexpected Windows proposal: %+v", meta)
				}
				respondMode(w, !bypass, true)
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
			f, in := setupReplay(t, proposal(call, "Inspect the project."))
			row, err := f.replay(context.Background(), api, in)
			want := "allow"
			if bypass {
				want = "deny"
			}
			if err != nil || !row.PrimarySent || !row.AuditMatched || row.Stage != "review" || row.Actual != want {
				t.Fatal(err, row)
			}
		})
	}
}
