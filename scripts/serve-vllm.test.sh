#!/usr/bin/env bash
# serve-vllm.sh with a stand-in server and curl: a first start that hangs is
# stopped and the second answers; a server that never answers fails after two
# tries. Needs setsid and jq; skipped where setsid is missing (macOS).
set -euo pipefail
command -v setsid > /dev/null || { echo "serve-vllm.test.sh: no setsid, skipped"; exit 0; }
here=$(cd "$(dirname "$0")" && pwd)
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
mkdir "$dir/bin"
# curl answers once the stand-in server has said it is ready.
cat > "$dir/bin/curl" <<CURL
#!/bin/sh
[ -f "$dir/ready" ] && echo '{"data":[{"id":"m"}]}' || exit 7
CURL
cat > "$dir/server" <<SERVER
#!/bin/sh
echo "start \$\$"
echo x >> "$dir/starts"
# Ready only from the start named by READY_ON.
[ "\$(wc -l < "$dir/starts")" -ge "\${READY_ON:-2}" ] && : > "$dir/ready"
exec sleep 600
SERVER
chmod +x "$dir/bin/curl" "$dir/server"
export PATH="$dir/bin:$PATH" SERVE_WAIT=2 SERVE_GRACE=0

fail() { echo "serve-vllm.test.sh: $1" >&2; exit 1; }

"$here/serve-vllm.sh" "$dir/log" http://x m "$dir/server" 2> "$dir/err" || fail "the second try should answer"
[ "$(wc -l < "$dir/starts")" -eq 2 ] || fail "expected two starts"
grep -q '^start ' "$dir/log.first" || fail "the first try's log is not kept"
first=$(sed -n 's/^start //p' "$dir/log.first")
second=$(sed -n 's/^start //p' "$dir/log")
kill -0 "$first" 2> /dev/null && fail "the hung server still runs"
kill -KILL -- "-$second"

rm -f "$dir/starts" "$dir/ready" "$dir/log.first"
if READY_ON=9 "$here/serve-vllm.sh" "$dir/log" http://x m "$dir/server" 2> "$dir/err"; then
  fail "a server that never answers should fail"
fi
[ "$(wc -l < "$dir/starts")" -eq 2 ] || fail "expected exactly two tries"
# A URL answered by something else is refused, and nothing is started.
: > "$dir/ready"
rm -f "$dir/starts"
if "$here/serve-vllm.sh" "$dir/log" http://x m "$dir/server" 2> "$dir/err"; then
  fail "a URL that already answers should be refused"
fi
[ ! -f "$dir/starts" ] || fail "a server was started beside one that answers"
echo "serve-vllm.test.sh: ok"
