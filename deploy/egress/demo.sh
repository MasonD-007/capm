#!/usr/bin/env bash
# Runs a pod that may reach api.github.com and nothing else, in a kind cluster.
#
#   demo.sh up     create the cluster, build the sidecar image, deploy the pod
#   demo.sh show   curl a declared host, an undeclared one, and around the proxy
#   demo.sh logs   follow the sidecar's log
#   demo.sh down   delete the cluster
#
# Needs docker, kind, kubectl and go. KIND_IMAGE picks another node image.
set -euo pipefail

cluster=capm-egress-demo
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
k() { kubectl --context "kind-$cluster" -n capm-demo "$@"; }

# try <what> <curl args>: prints the command and what curl says about it.
try() {
  printf '\n# %s\n$ curl' "$1"; shift
  printf ' %q' "$@"; echo
  k exec deploy/agent -c agent -- \
    curl -sS -m 10 -o /dev/null -w 'proxy: %{http_connect}  site: %{http_code}\n' "$@" 2>&1 | grep -v 'terminated with exit code' || true
}

case "${1:-}" in
up)
  kind get clusters 2>/dev/null | grep -qx "$cluster" ||
    kind create cluster --name "$cluster" ${KIND_IMAGE:+--image "$KIND_IMAGE"} --wait 120s
  docker build -f "$here/Dockerfile" -t capm-egress:dev "$root"
  kind load docker-image capm-egress:dev --name "$cluster"
  # Not a redirect into egress.txt: a failed run would leave an empty list.
  hosts="$(cd "$root" && go run ./cli egress "$here/demo")"
  printf '%s\n' "$hosts" >"$here/demo/egress.txt"
  kubectl --context "kind-$cluster" apply -k "$here/demo"
  k rollout status deploy/agent --timeout 180s
  ;;
show)
  try "declared in capm.yaml" https://api.github.com/zen
  try "not declared" https://example.com
  try "not declared, ignoring the proxy settings" --noproxy '*' https://example.com
  try "the same, by address, so without DNS" --noproxy '*' --resolve example.com:443:1.1.1.1 https://example.com
  ;;
logs) k logs deploy/agent -c capm-egress-proxy -f ;;
down) kind delete cluster --name "$cluster" ;;
*)
  sed -n '2,/^set/{/^set/!s/^# \{0,1\}//p}' "$0"
  exit 2
  ;;
esac
