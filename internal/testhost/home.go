// Package testhost creates isolated synthetic host trees for tests.
package testhost

import (
	"path/filepath"
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/evidence"
)

// Runner temp directories can have permissive inheritable ACLs.
func Home(t *testing.T) string {
	t.Helper()
	home := filepath.Join(t.TempDir(), "host")
	if err := evidence.MkdirPrivate(home); err != nil {
		t.Fatal(err)
	}
	return home
}
