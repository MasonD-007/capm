package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MasonD-007/capm/cli/internal/egress"
)

func TestEgressOutputParses(t *testing.T) {
	var out, errb bytes.Buffer
	args := []string{"egress", "testdata/pr-reviewer", "--allow-host", "model.example.net", "--allow-host", "api.github.com"}
	if code := run(args, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, &errb)
	}
	want := `# Written by capm egress for pr-reviewer 0.1.0.
# permissions.egress
api.github.com
# mcp
mcp.example.com
# added with --allow-host
model.example.net
`
	if out.String() != want {
		t.Errorf("got\n%s", &out)
	}
	allow, err := egress.ParseAllowlist(&out)
	if err != nil || len(allow) != 3 {
		t.Errorf("proxy reads %v, %v", allow, err)
	}
	// Not permitted, so it has to be said.
	if !strings.Contains(errb.String(), "api.anthropic.com") {
		t.Errorf("stderr does not name the base agent's hosts: %s", &errb)
	}
}

func TestEgressRefuses(t *testing.T) {
	bad := t.TempDir()
	os.WriteFile(filepath.Join(bad, "capm.yaml"), []byte("apiVersion: capm/v0\n"), 0o644)
	for _, c := range []struct {
		args []string
		code int
	}{
		{[]string{"egress", "testdata/pr-reviewer", "--allow-host", "*.example.com"}, 2},
		{[]string{"egress", "a", "b"}, 2},
		{[]string{"egress", bad}, 1},
		{[]string{"egress", t.TempDir()}, 1},
	} {
		var out, errb bytes.Buffer
		if code := run(c.args, &out, &errb); code != c.code || out.Len() != 0 {
			t.Errorf("%v: exit %d (want %d), stdout %q", c.args, code, c.code, &out)
		}
	}
}
