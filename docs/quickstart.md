# Quick start

Run the Omega control plane on your machine, ask its AuthZEN 1.0 endpoint whether a workload may read a document and get "no", create the domain the policy refers to, ask again and get "yes", then issue an X.509-SVID for that workload. You need Go 1.26.11 or later (or Docker) and `curl`; no cloud account or Kubernetes cluster. The server runs with its development defaults: a self-signed CA, SQLite, and no authentication on the API. That is for trying it out only; [SECURITY.md](../SECURITY.md) says what pre-alpha means.

## Install

<!-- tabs -->

### From source

Needs Go 1.26.11 or later (the `go` line in `go.mod`). `make build` writes `bin/omega`; the steps below run from the repository root.

```sh
git clone https://github.com/dyokto/omega
cd omega
make build
export PATH="$PWD/bin:$PATH"
```

### Go

v0.15.2, the latest release, was tagged before the repository moved to `github.com/dyokto`, so its module path is still `github.com/kanywst/omega`. Releases after it install from `github.com/dyokto/omega/cmd/omega`. The steps below also need a clone of the repository for the example policy.

```sh
go install github.com/kanywst/omega/cmd/omega@v0.15.2
git clone https://github.com/dyokto/omega
cd omega
```

### Container image

The v0.15.2 image is `ghcr.io/kanywst/omega:0.15.2` (linux/amd64 and linux/arm64); later releases publish to `ghcr.io/dyokto/omega`. This runs the server the next section starts, with the example policy mounted; the `curl` steps are the same.

```sh
git clone https://github.com/dyokto/omega
cd omega
docker run --rm -p 127.0.0.1:8080:8080 \
  -v "$PWD/examples/local-pdp/policies:/policies:ro" \
  ghcr.io/kanywst/omega:0.15.2 \
  server --http-addr 0.0.0.0:8080 --data-dir /tmp/omega --policy-dir /policies
```

### Docker Compose

Builds the images from source and starts the control plane on `127.0.0.1:8080`, two node agents, the [hello-svid](../examples/hello-svid/) mTLS demo and the admin dashboard on `127.0.0.1:3000`. Its server loads no policies, so every evaluation is denied until you add one ([Stored policies](policies.md)). `make docker-down` stops it and deletes its data.

```sh
git clone https://github.com/dyokto/omega
cd omega
make docker-up
```

### Helm

Installs the control plane as a StatefulSet and the node agent as a DaemonSet. [The chart's README](../charts/omega/README.md) lists its values.

```sh
helm repo add omega https://dyokto.github.io/omega/
helm repo update
helm install omega omega/omega --version 0.15.2 --set server.trustDomain=example.com
```

<!-- /tabs -->

Check the binary is on your `PATH`. A release or `make build` prints the version; a `go install` or plain `go build` prints `dev`.

```console
$ omega --version
omega version v0.15.2
```

## Start the control plane

[`examples/local-pdp/policies/media.cedar`](../examples/local-pdp/policies/media.cedar) is the only policy loaded. It permits any workload in the domain `media` to read, and nothing else:

```text
@id("media-may-read")
permit (
  principal in Domain::"media",
  action == Action::"read",
  resource
);
```

Start the server in the background with a fresh data directory:

<!-- test: run -->
```sh
omega server --data-dir "$(mktemp -d)" --policy-dir examples/local-pdp/policies &
```

Wait until it answers:

```console
$ curl -s --retry 10 --retry-connrefused --retry-delay 1 http://127.0.0.1:8080/healthz
ok
```

On start it prints warnings that the CA is self-signed and that, without `--require-auth`, anyone who can reach the port can mint an SVID for any identity. Both are expected here.

## A request the policy does not permit

Ask whether `spiffe://omega.local/media/web` may read the document `news-1`:

```console
$ curl -sS -X POST http://127.0.0.1:8080/access/v1/evaluation \
    -H 'Content-Type: application/json' \
    -d '{"subject":{"type":"Spiffe","id":"spiffe://omega.local/media/web"},"action":{"name":"read"},"resource":{"type":"Doc","id":"news-1"}}'
{"decision":false}
```

No domain `media` exists yet, so the workload is in no domain and no policy permits the request. Omega denies anything no policy permits. A default deny has nothing to explain, so the response carries no `reasons`.

## Create the domain

A SPIFFE ID belongs to the deepest domain whose labels prefix its path, so creating `media` puts `spiffe://omega.local/media/web` in it ([Domains](domains.md)):

```console
$ curl -sS -X POST http://127.0.0.1:8080/v1/domains \
    -H 'Content-Type: application/json' -d '{"name":"media"}'
{"name":"media","created_at":"2026-12-03T23:16:33.739365412Z"}
```

This write is open only because the server runs without `--require-auth`. With it, only a `--domain-root-admin` can create a top-level domain. `omega domain create media` does the same from the CLI.

## The same request, permitted

```console
$ curl -sS -X POST http://127.0.0.1:8080/access/v1/evaluation \
    -H 'Content-Type: application/json' \
    -d '{"subject":{"type":"Spiffe","id":"spiffe://omega.local/media/web"},"action":{"name":"read"},"resource":{"type":"Doc","id":"news-1"}}'
{"decision":true,"context":{"reasons":["media-may-read"]},"reasons":["media-may-read"]}
```

`context.reasons` names the policy that permitted it. The top-level `reasons` repeats it: AuthZEN 1.0 defines only `decision` and `context`, and Omega keeps the extra key for PEPs written before `context` existed ([deviations](conformance-authzen.md#deviations-worth-reading-before-integrating)). A workload outside `media` is still denied:

```console
$ curl -sS -X POST http://127.0.0.1:8080/access/v1/evaluation \
    -H 'Content-Type: application/json' \
    -d '{"subject":{"type":"Spiffe","id":"spiffe://omega.local/payments/ledger"},"action":{"name":"read"},"resource":{"type":"Doc","id":"news-1"}}'
{"decision":false}
```

## Issue an X.509-SVID

`omega svid issue` makes a key and a CSR locally and has the control plane sign an X.509-SVID for the SPIFFE ID. `.omega/` is in `.gitignore`.

```console
$ omega svid issue --spiffe-id spiffe://omega.local/media/web --out-dir .omega/svid
wrote .omega/svid/{svid,bundle,key}.pem (expires_at=2026-12-04T08:40:14+09:00)
$ openssl x509 -in .omega/svid/svid.pem -noout -text | grep -o 'URI:spiffe://.*'
URI:spiffe://omega.local/media/web
```

The SVID is valid for 30 minutes. In a real deployment a workload does not call this; it fetches its SVID from `omega agent` over the SPIFFE Workload API, which `make demo` shows end to end. Stop the server with `kill %1`.

## Verify a release

The v0.15.2 artifacts were built while the repository was `kanywst/omega`, so their signing identity names that path; releases after it are signed by `https://github.com/dyokto/omega/.github/workflows/ci.yml`. The image signature uses cosign's older signature format, which cosign 3 reads only with `--new-bundle-format=false`.

The container image, its signature and its SLSA build provenance:

<!-- test: skip -->
```console
$ cosign verify --new-bundle-format=false ghcr.io/kanywst/omega:0.15.2 \
    --certificate-identity-regexp '^https://github\.com/kanywst/omega/\.github/workflows/ci\.yml@refs/tags/v' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com > /dev/null
...
Verification for ghcr.io/kanywst/omega:0.15.2 --
The following checks were performed on each of these signatures:
  - The cosign claims were validated
  - Existence of the claims in the transparency log was verified offline
  - The code-signing certificate was verified using trusted certificate authority certificates
$ gh attestation verify oci://ghcr.io/kanywst/omega:0.15.2 --bundle-from-oci --repo kanywst/omega
```

The Helm chart, with the sigstore bundle attached to the `omega-0.15.2` release:

<!-- test: skip -->
```console
$ gh release download omega-0.15.2 -R dyokto/omega
$ cosign verify-blob --bundle omega-0.15.2.tgz.sigstore.json \
    --certificate-identity-regexp '^https://github\.com/kanywst/omega/\.github/workflows/ci\.yml@refs/tags/v' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    omega-0.15.2.tgz
Verified OK
```

[RELEASING.md](../RELEASING.md) also verifies the per-architecture SPDX SBOM attestations.

## Next

- [Stored policies](policies.md): manage Cedar policies over the API, with ETags and an audit row per change
- [Domains](domains.md) and [Groups](groups.md): delegated namespaces and expiring memberships that policies can use
- [AuthZEN 1.0 conformance](conformance-authzen.md): section by section, what Omega implements and where it departs
- [Threat model](threat-model.md): what the defaults above leave open, and what closes it
