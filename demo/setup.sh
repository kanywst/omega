# shellcheck shell=bash
# Sourced, hidden, at the start of demo/demo.tape. Builds omega, issues a
# throwaway demo CA with openssl, and starts on loopback:
#   - the control plane on 127.0.0.1:18443 (mTLS, --require-auth), with one
#     file policy that lets every workload read;
#   - a node agent whose local AuthZEN PDP answers on 127.0.0.1:18181 and
#     syncs the signed policy bundle every second.
# The ports are fixed so every render shows the same commands. Nothing
# leaves the machine. demo_cleanup stops both and removes the directory.
demo_repo=$PWD
# Build output goes to build.log: on a cold module cache "go: downloading"
# lines would scroll the SETUP_OK marker out of what the tape waits on.
demo_dir=$(mktemp -d "${TMPDIR:-/tmp}/omega-demo.XXXXXX")
demo_pids=()
demo_cleanup() {
  [ ${#demo_pids[@]} -eq 0 ] || { kill "${demo_pids[@]}"; wait "${demo_pids[@]}"; } 2>/dev/null
  cd "$demo_repo" && rm -rf "$demo_dir"
}
demo_fail() { echo "setup: $1" >&2; demo_cleanup; return 1; }

go build -o "$demo_dir/bin/omega" ./cmd/omega >>"$demo_dir/build.log" 2>&1 || { tail -20 "$demo_dir/build.log"; demo_fail "build"; return 1; }
export PATH="$demo_dir/bin:$PATH"
cd "$demo_dir" || return 1
mkdir -p pki policies
cat >policies/read.cedar <<'CEDAR'
// Every workload may read.
@id("workloads-may-read")
permit (principal, action == Action::"read", resource);
CEDAR

# demo_key NAME: a P-256 key.
demo_key() {
  openssl ecparam -name prime256v1 -genkey -noout -out "pki/$1.key" 2>/dev/null
}
# demo_issue NAME SAN: a leaf signed by the demo CA.
demo_issue() {
  printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=%s\n' "$2" >"pki/$1.ext"
  demo_key "$1" &&
    openssl req -new -key "pki/$1.key" -subj "/CN=$1" -out "pki/$1.csr" 2>/dev/null &&
    openssl x509 -req -in "pki/$1.csr" -CA pki/ca.pem -CAkey pki/ca.key -CAcreateserial \
      -days 1 -extfile "pki/$1.ext" -out "pki/$1.pem" 2>/dev/null
}
{
  demo_key ca &&
    openssl req -x509 -key pki/ca.key -subj "/CN=demo-ca" -days 1 -out pki/ca.pem 2>/dev/null &&
    demo_issue server IP:127.0.0.1 &&
    demo_issue root URI:spiffe://omega.local/platform/root &&
    demo_issue agent URI:spiffe://omega.local/nodes/n1 &&
    demo_key bundle &&
    openssl ec -in pki/bundle.key -pubout -out pki/bundle.pub 2>/dev/null
} || { demo_fail "pki"; return 1; }

omega server --http-addr 127.0.0.1:18443 --trust-domain omega.local \
  --data-dir server --policy-dir policies \
  --tls-cert pki/server.pem --tls-key pki/server.key --client-ca pki/ca.pem \
  --require-auth --domain-root-admin spiffe://omega.local/platform/root \
  --decision-recorder spiffe://omega.local/nodes/ \
  --policy-bundle-signing-key pki/bundle.key >server.log 2>&1 &
demo_pids+=($!)
# omega policy writes need the root admin's certificate over mTLS.
ROOT_ADMIN="--server https://127.0.0.1:18443 --server-ca pki/ca.pem --client-cert pki/root.pem --client-key pki/root.key"
# shellcheck disable=SC2086 # ROOT_ADMIN is a list of flags.
for _ in $(seq 1 100); do omega policy list $ROOT_ADMIN >/dev/null 2>&1 && break; sleep 0.1; done
# shellcheck disable=SC2086
omega policy list $ROOT_ADMIN >/dev/null || { demo_fail "server"; return 1; }

omega agent --socket agent.sock --server https://127.0.0.1:18443 \
  --server-ca pki/ca.pem --client-cert pki/agent.pem --client-key pki/agent.key \
  --policy-bundle-key pki/bundle.pub --decision-spool decisions.spool \
  --map "uid=$(id -u),id=spiffe://omega.local/media/web" \
  --local-pdp-addr 127.0.0.1:18181 --policy-sync-interval 1s >agent.log 2>&1 &
demo_pids+=($!)
demo_synced() { curl -fsS http://127.0.0.1:18181/healthz 2>/dev/null | grep -q '"revision":"[0-9a-f]'; }
for _ in $(seq 1 100); do demo_synced && break; sleep 0.1; done
demo_synced || { demo_fail "agent"; return 1; }

# The AuthZEN request the demo sends: may media/web read doc-1?
cat >media-web.json <<'JSON'
{
  "subject": {"type": "Spiffe", "id": "spiffe://omega.local/media/web"},
  "action": {"name": "read"},
  "resource": {"type": "Doc", "id": "doc-1"}
}
JSON
printf '%s\n' 'forbid (principal == Spiffe::"spiffe://omega.local/media/web", action, resource);' >block-media-web.cedar
export PS1='\[\e[38;2;255;91;20m\]$\[\e[0m\] '
