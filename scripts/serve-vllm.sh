#!/usr/bin/env bash
# serve-vllm.sh LOG URL MODEL COMMAND...: start the vLLM server in the
# background and wait for URL to list MODEL. Its CPU engine sometimes hangs
# after warm-up and never answers (#745), so a start that has not answered
# within SERVE_WAIT seconds, or has exited, is stopped and made once more.
# The two tries share the 600 s one start used to be given, stopping the
# first included. A URL that already answers is refused: it is not the server
# started here. Before a try is stopped, its Python processes write their
# stacks to LOG (SIGABRT with PYTHONFAULTHANDLER), to show where it hung.
# The first try's log is kept beside the second's as LOG.first. Needs setsid.
set -euo pipefail
log=${1:?usage: $0 LOG URL MODEL COMMAND...} url=${2:?} model=${3:?}
shift 3
wait=${SERVE_WAIT:-300}
export PYTHONFAULTHANDLER=1

answers() { curl -fsS --max-time 5 "$url" 2> /dev/null | jq -e --arg m "$model" 'any(.data[]; .id == $m)' > /dev/null; }

grace=${SERVE_GRACE:-10} dump=${SERVE_DUMP:-2}
if answers; then
  echo "serve-vllm.sh: $url already answers before the server is started" >&2
  exit 1
fi

begun=$SECONDS
for try in 1 2; do
  # Its own process group, so its engine and workers stop with it.
  setsid "$@" > "$log" 2>&1 &
  server=$!
  # Try N ends by N * wait after the first began, less the time to stop it.
  end=$((begun + wait * try - grace - dump))
  while ((SECONDS < end)) && kill -0 "$server" 2> /dev/null; do
    if answers && kill -0 "$server" 2> /dev/null; then exit 0; fi
    sleep 1
  done
  echo "serve-vllm.sh: try $try did not answer within ${wait}s:" >&2
  kill -ABRT -- "-$server" 2> /dev/null || true
  sleep "$dump"
  tail -n 200 "$log" >&2
  kill -TERM -- "-$server" 2> /dev/null || true
  sleep "$grace"
  kill -KILL -- "-$server" 2> /dev/null || true
  wait "$server" 2> /dev/null || true
  if ((try == 1)); then cp "$log" "$log.first"; fi
done
exit 1
