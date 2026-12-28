#!/usr/bin/env bash
# Runs a pod that may reach api.github.com and nothing else, in a local k3s
# node (k3s in Docker).
#
#   demo.sh up     start a new k3s node, build the sidecar image, deploy the pod
#   demo.sh show   curl a declared host, an undeclared one, and around the proxy
#   demo.sh logs   follow the sidecar's log
#   demo.sh down   delete the k3s node
#
# Needs docker and go. K3S_IMAGE picks another k3s version.
set -euo pipefail

node=capm-egress-k3s
image="${K3S_IMAGE:-rancher/k3s:v1.37.4-k3s1}"
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
k() { docker exec "$node" kubectl -n capm-demo "$@"; }

# try <what> <curl args>: prints the command and what curl says about it.
try() {
  printf '\n# %s\n$ curl' "$1"; shift
  printf ' %q' "$@"; echo
  k exec deploy/agent -c agent -- \
    curl -sS -m 10 -o /dev/null -w 'proxy: %{http_connect}  site: %{http_code}\n' "$@" 2>&1 | grep -v 'terminated with exit code' || true
}

case "${1:-}" in
up)
  # Before anything is started. Not a redirect into egress.txt: a failed run
  # would leave an empty list.
  hosts="$(cd "$root" && go run ./cli egress "$here/demo")"
  printf '%s\n' "$hosts" >"$here/demo/egress.txt"
  docker build -f "$here/Dockerfile" -t capm-egress:dev "$root"

  # Always a new node: k3s does not survive its container getting another IP.
  docker rm -fv "$node" >/dev/null 2>&1 || true
  docker run -d --privileged --name "$node" -v "$here:/egress:ro" "$image" \
    server --disable=traefik,servicelb,metrics-server,local-storage >/dev/null
  echo "waiting for k3s"
  for _ in $(seq 90); do
    # The service account is the last thing a pod needs.
    k -n default get serviceaccount default >/dev/null 2>&1 && break
    sleep 1
  done
  docker save capm-egress:dev | docker exec -i "$node" ctr -n k8s.io images import - >/dev/null
  k apply -k /egress/demo
  k rollout status deploy/agent --timeout 180s
  ;;
show)
  try "declared in capm.yaml" https://api.github.com/zen
  try "not declared" https://example.com
  try "not declared, ignoring the proxy settings" --noproxy '*' https://example.com
  try "the same, by address, so without DNS" --noproxy '*' --resolve example.com:443:1.1.1.1 https://example.com
  ;;
logs) k logs deploy/agent -c capm-egress-proxy -f ;;
down) docker rm -fv "$node" ;;
*)
  sed -n '2,/^set/{/^set/!s/^# \{0,1\}//p}' "$0"
  exit 2
  ;;
esac
