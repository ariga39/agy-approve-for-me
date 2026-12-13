package audit

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/evidence"
	"github.com/ariga39/agy-approve-for-me/internal/testhost"
)

func TestAuditExistingParentAllowsReaders(t *testing.T) {
	home := testhost.Home(t)
	if err := testhost.Share(home, false); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, "logs", "audit.jsonl")
	if err := Append(path, time.Now(), validResult()); err != nil {
		t.Fatal(err)
	}
	if _, err := evidence.Stat(filepath.Dir(path), evidence.ConfigDir); err != nil {
		t.Fatal("new directory is not private", err)
	}
}
