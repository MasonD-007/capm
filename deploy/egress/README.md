# capm egress on Kubernetes

Limits an agent pod to the hosts its `capm.yaml` declares.

```
capm.yaml ──capm egress──▶ egress.txt ──ConfigMap──▶ proxy sidecar (uid 15001) ──▶ declared hosts:443
                                                          ▲
                               agent (uid 1000) ──────────┘
                                      └──▶ anything else: rejected by the pod firewall
```

- `capm egress <dir>` prints one host per line: `permissions.egress` plus the
  hosts of `mcp` servers.
- `capm-egress-proxy` is an HTTPS CONNECT proxy on the pod's loopback. It
  tunnels to those hosts on port 443, answers 403 to everything else, and logs
  each request as a line of JSON. It does not decrypt anything.
- An init container loads [rules.nft](rules.nft), which lets only the proxy's
  uid open connections out of the pod. This is the enforcement: a client that
  ignores `HTTPS_PROXY` gets no network at all, DNS included.

## Demo

Runs a k3s node in Docker. Needs docker and go.

```sh
deploy/egress/demo.sh up
deploy/egress/demo.sh logs    # in a second terminal
deploy/egress/demo.sh show
deploy/egress/demo.sh down
```

`show` curls `api.github.com` (declared), `example.com` (403 from the proxy),
and `example.com` again while ignoring the proxy (no connection).

## Use it for your own agent

Needs Kubernetes 1.29 or newer (native sidecars) and nodes with nftables.
Tested on k3s v1.37.4 and v1.38.0-rc3.
Build the image from [Dockerfile](Dockerfile) and push it to your registry;
capm does not publish one yet. On a single k3s node you can skip the registry:
`docker save capm-egress:dev | sudo k3s ctr images import -`. Then, in your overlay (see [demo](demo)):

1. Label the Deployment `capm.dev/egress: enforced` and name its agent
   container `agent`. **Without the label nothing is added and nothing is
   enforced.**
2. Write the list, adding your model endpoint and any of the base agent's own
   hosts you want to permit. These are never added silently.

   ```sh
   capm egress ./my-agent --allow-host api.anthropic.com > egress.txt
   ```
3. Reference the component, generate the ConfigMap, and set the image:

   ```yaml
   components:
     - ../component
   configMapGenerator:
     - name: capm-egress
       files: [egress.txt]
   images:
     - name: capm-egress
       newName: registry.example.com/capm-egress
       newTag: "1"
   ```

Check the result with `kubectl kustomize`: `capm-egress-firewall` must be the
first init container. The agent runs as uid 1000, without capabilities.

## Changing the list

Update `egress.txt` and run `kubectl apply -k` again. The ConfigMap's name
contains a hash of the list, so a new list replaces the pod. This is
deliberate: what a pod may reach is fixed for its lifetime, and every change
shows up as a rollout.

- Whatever the agent was doing is lost with the old pod.
- The old pod keeps the old list until it has shut down, up to
  `terminationGracePeriodSeconds` (30 by default).
- Editing the ConfigMap in the cluster has no effect on running pods. Keep
  kustomize's name hash on (no `disableNameSuffixHash`), or a changed list will
  not reach them either.

## Limits

- **Names, not content.** The proxy connects to the declared host but cannot
  see inside TLS. Anything that host will accept or relay, including another
  site behind the same CDN, is reachable.
- **Port 443 through a proxy only.** No plain HTTP, SSH or UDP. Clients must
  honour `HTTPS_PROXY`; Node's built-in `fetch` needs `NODE_USE_ENV_PROXY=1`.
- **Public addresses only.** A declared host that resolves to a private,
  link-local or CGNAT address is refused, because the bundle's publisher
  controls that DNS. In-cluster services are therefore unreachable, even when
  listed. A cluster that uses public address ranges internally is not covered.
- **Extra containers.** Do not run another container in the pod as uid 15001,
  or as root with capabilities: it could get past the firewall.
- **Inbound is not restricted**, and replies to inbound TCP connections are
  allowed. Use a NetworkPolicy for that.
- Mounts, secrets and the rest of the manifest are not handled here.
