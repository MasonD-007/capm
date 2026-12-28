package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/MasonD-007/capm/cli/internal/client"
	"github.com/MasonD-007/capm/manifest"
)

const egressUse = "usage: capm egress [dir] [--allow-host HOST]..."

// egressCmd prints the allowlist that capm-egress-proxy enforces in a
// Kubernetes pod (deploy/egress): the bundle's declared hosts, its MCP hosts
// (there is no sbx gateway in a pod, so the agent connects to them itself),
// and the hosts the installer adds.
func egressCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("egress", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var extra multiFlag
	fs.Var(&extra, "allow-host", "")
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			fmt.Fprintf(stderr, "capm egress: %v\n%s\n", err, egressUse)
			return 2
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if len(pos) > 1 {
		fmt.Fprintln(stderr, egressUse)
		return 2
	}
	for _, h := range extra {
		if !manifest.ValidHost(h) {
			fmt.Fprintf(stderr, "capm egress: --allow-host %q must be a lowercase hostname\n", h)
			return 2
		}
	}
	dir := "."
	if len(pos) == 1 {
		dir = pos[0]
	}
	data, err := os.ReadFile(filepath.Join(dir, manifest.FileName))
	if err != nil {
		fmt.Fprintf(stderr, "capm egress: %s\n", client.Sanitize(err.Error()))
		return 1
	}
	m, err := manifest.Parse(data)
	if err == nil {
		err = m.Validate()
	}
	if err != nil {
		fmt.Fprintf(stderr, "capm egress: invalid manifest:\n%s\n", client.Sanitize(err.Error()))
		return 1
	}

	fmt.Fprint(stdout, egressAllowlist(m, extra))
	s := m.EnforcedSummary()
	var missing []string
	for _, h := range s.BaseHosts {
		if !slices.Contains(extra, h) && !slices.Contains(s.Egress, h) {
			missing = append(missing, h)
		}
	}
	if len(missing) > 0 {
		fmt.Fprintf(stderr, "note: the base agent's own hosts are not in the list: %s\n", strings.Join(missing, ", "))
	}
	fmt.Fprintln(stderr, "note: add your model endpoint's host, and any base agent host you want to permit, with --allow-host")
	return 0
}

// egressAllowlist renders the list, one host per line. m must be valid: its
// name and version are then safe inside a comment.
func egressAllowlist(m *manifest.Manifest, extra []string) string {
	var b strings.Builder
	seen := map[string]bool{}
	section := func(title string, hosts []string) {
		slices.Sort(hosts)
		first := true
		for _, h := range hosts {
			if seen[h] {
				continue
			}
			seen[h] = true
			if first {
				fmt.Fprintf(&b, "# %s\n", title)
				first = false
			}
			fmt.Fprintln(&b, h)
		}
	}
	s := m.EnforcedSummary()
	fmt.Fprintf(&b, "# Written by capm egress for %s %s.\n", m.Metadata.Name, m.Metadata.Version)
	section("permissions.egress", s.Egress)
	var mcp []string
	for _, c := range s.MCP {
		mcp = append(mcp, c.Host)
	}
	section("mcp", mcp)
	section("added with --allow-host", slices.Clone(extra))
	return b.String()
}
