---
name: capsules-evidence
description: Read this node's Mesh Evidence from a terminal or an agent - which requests were paid, what was paid and received as the host reported it, whether a spend went over its cap, one request's detail and its receipt, and what is in place - with the `capsules` commands.
---

# Capsules Evidence in a terminal

Use these when asked what this node paid or received, whether a request was paid, why a request has no receipt, or whether Evidence is set up. They read this node's files by hand; the node need not be running, except for `doctor`.

A row is a "payment" only when the wallet moved money; otherwise it is a "request".

## Running it

`capsules` is the plugin's own executable, in the directory mesh-llm installed the plugin into (`mesh-llm plugins list` shows the plugin). Run it by that full path, or put the directory on `PATH`; the examples below write `capsules`.

## Commands

Run `capsules --help` for the full text. Add `--json` for stable JSON. `list`, `summary`, `show` and `receipt` take `--data-dir DIR` to read another data directory (default: the plugin's own); with no ledger there they exit 1 and say to pass `--data-dir`.

- `capsules list` paid requests: time, counterparty (short id), model, tokens, amount, whether both sides agree (`yes`, `no`, or `not checked` where this command cannot judge, such as a request this node served or one with no record from the other side yet), over-cap flag.
- `capsules summary [--since YYYY-MM-DD]` paid and received as the host reported them, received money on no recorded request included, and money paid that no request on this device matches (counted in paid, named on its own line, `paid_no_request_msat` with `--json`) (a payment the host never reported, such as a deposit on a request refused before it was sent, is missing, so this is not the wallet's balance), and each agreement's spend against its cap, those over it flagged, and "not judged yet" where a payment's amount is missing (the figure is the agreement's running total, not limited to `--since`; this plugin does not enforce the cap).
- `capsules show <id>` one request. Both nodes print the same id for a request, the shared id: the SHA-256 of its client nonce. A request whose client sent no nonce has only this node's local alias (`digest:…@<record id>`), and `show` says so. A `digest:` id is always local, never shared. The id may be the shared id, a request id, client nonce, local alias, capsule id, payment hash or the reply's `X-Exchange-Id` (the id on the node your client sent the request to: that node finds it from its own record, the serving node once that node's record of the request is here and matched to it) (a prefix of 6+ characters works if unambiguous; a `digest:` alias is matched whole). An id that names two requests is refused as ambiguous (exit 3), never answered with one of them; another node's local alias is not found. A local alias may be given as printed, with its `local alias` label.
- `capsules receipt <id> [--out FILE]` writes the receipt page, the same kind of self-contained `.html` file the web view's "Save receipt page" saves (on a served request the web view's may also list the other side's record) (default `mesh-receipt-<key>-<time>.html`; it checks itself offline, and its "Save bundle" button gives the bundle back byte for byte). Where there is no receipt it writes the page that says why, as the web view does (which offers no button at all for a request that names no payment record and shows no payment): no record, or no receipt yet (a payment no signed checkpoint covers yet gets its receipt once the node signs one; run it again later). A served request has a receipt only when its payment record names exactly one exchange. `--bundle` writes the receipt bundle's JSON instead (default `receipt-bundle.json`) and fails with the reason when there is none. An existing file is never overwritten. For a served request this command can't check the other side's record: its receipt doesn't list it, and one line on stderr says so when such a record is there. The web view's receipt may list it.
- `capsules doctor [--port N]` what is in place and what is not (asks the running node through `mesh-llm plugins call`, and its first line, or `console` with `--json`, names the console it asked: `--port` on this machine, else `CAPSULES_HOST_CONSOLE_URL`, else `MESH_LLM_CONSOLE_URL`, else `http://127.0.0.1:3131`; an address other than `http://127.0.0.1:PORT` or `http://localhost:PORT` exits 1 and asks for `--port`). With several nodes on one machine set the variable or `--port`: the node's `HOME` alone does not choose it. Its `paid_deals` line says how many paid exchanges have no deal and why. With no `mesh-llm` on `PATH` it exits 1 and says so. On a host that sends no prices the first finding is `price rule: not checked - inactive: ...`: the price rule cannot check the current price, and a payer's ceiling is set in pay-lightning.
- `capsules ops` the operations the node exposes.

Exit codes: 0 done, 1 failed, 2 wrong usage, 3 no such request or an id that names more than one. With `--json` an error from a command listed here is `{"error": {"code": ..., "message": ...}}` on stderr, `code` one of `failed`, `usage`, `not_found`, `ambiguous`.

## Operations that change records

`evidence_delete_stored_text`, `evidence_rebuild_index` and `evidence_start_new_history` run only with `--input '{"confirm": true}'` in `mesh-llm plugins call`. Without it they say what they would do. Ask the person before sending it.
