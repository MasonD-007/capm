// Command capm-egress-proxy is the sidecar that enforces a bundle's declared
// hosts in a Kubernetes pod. See deploy/egress/README.md.
package main

import (
	"flag"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/MasonD-007/capm/cli/internal/egress"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:15001", "address to listen on")
	path := flag.String("allowlist", "/etc/capm/egress.txt", "allowlist written by capm egress")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	fail := func(err error) {
		log.Error("cannot start", "error", err.Error())
		os.Exit(1)
	}
	f, err := os.Open(*path)
	if err != nil {
		fail(err)
	}
	allow, err := egress.ParseAllowlist(f)
	f.Close()
	if err != nil {
		fail(err)
	}
	log.Info("listening", "address", *listen, "hosts", len(allow))
	s := &http.Server{Addr: *listen, Handler: egress.NewProxy(allow, log), ReadHeaderTimeout: 10 * time.Second}
	fail(s.ListenAndServe())
}
