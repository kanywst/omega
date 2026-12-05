# The README demo. Render with demo/render.sh (vhs v0.12.1); the theme and
# shared settings come from demo/style/. Set lines go first: vhs ignores a
# Set that comes after any other command.
Require go
Require openssl
Require curl
Require jq

# Build omega, issue a demo CA and start the control plane and a node agent
# on loopback, out of sight. The marker is split with quotes so it only
# appears in the command's output, never in the typed line. A failed setup
# never prints it, so the render fails.
Hide
Type `source demo/setup.sh && echo "SETUP""_OK"`
Enter
Wait+Screen@300s /SETUP_OK/
Type "clear"
Enter
Sleep 300ms
Show

# An AuthZEN 1.0 evaluation request for a SPIFFE ID.
Type "cat media-web.json"
Sleep 300ms
Enter
Wait
Sleep 1.2s

# The node agent's local PDP allows it under the file policy. jq keeps the
# decision and the policies that made it.
Type "curl -s --json @media-web.json 127.0.0.1:18181/access/v1/evaluation | jq -c '{decision, reasons}'"
Sleep 300ms
Enter
Wait
Sleep 1.6s

# A root admin stores a forbid through the policy API. jq drops the
# timestamps so every render is the same.
Type "cat block-media-web.cedar"
Sleep 300ms
Enter
Wait
Sleep 1.2s
Type "omega policy apply -f block-media-web.cedar $ROOT_ADMIN | jq -c '{id, version, created_by}'"
Sleep 300ms
Enter
Wait
Sleep 1.6s

# The agent picks up the signed bundle on its next sync (every second) and
# denies, naming the stored policy.
Type "curl -s --json @media-web.json 127.0.0.1:18181/access/v1/evaluation | jq -c '{decision, reasons}'"
Sleep 300ms
Enter
Wait
Sleep 4s

Hide
Type "demo_cleanup"
Enter
# Stopping the server and agent takes a moment; wait so the directory is gone.
Wait
