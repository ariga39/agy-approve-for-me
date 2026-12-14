package reviewer

import (
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/testhost"
)

func checkSandboxPermissions(t *testing.T, home, p string, must func(error)) {
	t.Helper()
	must(testhost.Share(p, true))
	if ok, _ := hostSandbox(home); !ok {
		t.Error("rejected shared settings", p)
	}
	must(testhost.Share(p, false))
	if ok, _ := hostSandbox(home); !ok {
		t.Error("rejected foreign reader", p)
	}
}
