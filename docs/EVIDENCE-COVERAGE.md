<!-- SPDX-License-Identifier: Apache-2.0 -->
# Evidence coverage: what each side seals today, and what proves it

Answers [#610](https://github.com/Mesh-LLM/capsules-plugin/issues/610) (evidence should work for every type of inference). For each way a request is served, each request type and each mode, it says whether the **buyer** (the requester's node, which seals a `requested` half) and the **provider** (the serving node, which seals a `served` half) seal their record today, and links the test or run that proves it.

Read at: capsules-plugin `main` @ `054fb09a`; mesh-llm `origin/main` @ `8b7f118` (host code is read-only here). As of 2026-12-15 CST.

A record's coverage is not its meaning: [EVIDENCE-GUARANTEES.md](EVIDENCE-GUARANTEES.md) says what a sealed record shows and does not show.

## How to read a cell

- **yes**: a test or run asserts that side's sealed record for exactly that case. The link is the proof.
- **no, not proven**: nothing runs this case, or only a unit test does. The link, when there is one, is what exists instead; it is not a proof of sealing. Every such cell names its gap issue.
- **no, broken**: shown failing. None today.
- **no, upstream**: the plugin cannot seal it until the host publishes the event. The gap issue names the host ask.

"Free" is a request with no payment attached; "paid" carries a deal. The standing runs are free traffic (`two_node_e2e.rs:779`).

## What decides whether a record is sealed

The plugin seals from the host's `openai.exchange.v1` terminal event. Its predicates read the dispatch path, the status, a failure class and, for another plugin's endpoint, the serving plugin the host names (`lifecycle_channel.rs:442-522`). They do not read the request type or whether the response streamed. A provider-side success served by this node's own engine also needs the served model's identity in the event: at least one of architecture, model identity hash or weights digest (`lifecycle_channel.rs:458-485`), which is what keeps this plugin's own stub from being sealed twice; the buyer's `requested` half needs none (`lifecycle_channel.rs:517-522`). So a type or mode is covered when the host publishes that event for it and a run shows both records.

The host side, read at the pinned SHA:

- A request routed to a model (served locally or sent to a peer) publishes the event for any such request but a tokenize call (`network/openai/ingress.rs:988-1013`, `:1060`). The buyer's `RemoteMesh` pair is published where the request is routed to a peer (`ingress/missing_model.rs:99-115`, `ingress/exchange_events.rs:414`).
- The plugin hook admission knows only chat completions, completions, responses and responses/compact (`exchange_admission.rs:309-316`). That list gates the hook, not the lifecycle event, so it does not say Anthropic messages or embeddings go unsealed.
- A plugin endpoint is chosen by path and protocol (`plugin/inference_routing.rs:37`): a path the endpoint's protocol does not serve never reaches it.
- The task paths the host names: `/v1/chat/completions`, `/v1/completions`, `/v1/responses` (`/compact`), `/v1/messages` (`/count_tokens`), `/v1/audio/transcriptions`, `/v1/audio/translations`, `/v1/embeddings`, `/v1/rerank`, `/v1/audio/speech`, `/v1/realtime`, `/mesh/v1/documents/ocr`, `/mesh/v1/images/similarity`, `/mesh/v1/images/depth`, `/skippy/v1/images/classify` (`network/openai/workload_routing.rs:61-84`) and the typed System One paths `/v1/systemone`, `/systemone`, `/v1/decisions` (`workload_routing.rs:32-40`).

## 1. mesh-llm's own engine, one node serves

Gap [#617](https://github.com/Mesh-LLM/capsules-plugin/issues/617) is the one umbrella issue for this section's rows; its body lists the per-type work.

| Request type | Mode | Buyer | Provider | Proof or gap |
|---|---|---|---|---|
| Chat completions | not streamed, free | **yes** | **yes** | Three exchanges asked of the provider by id (`scripts/e2e-two-node.sh`, the exchange loop), and the `chat` case of the request-type matrix; the scenario checks assert each side's half ([`each_side_sealed_its_own_record_of_every_exchange`](../crates/evidence-plugin/src/two_node_e2e.rs), [`every_request_type_is_sealed_once_by_each_side_or_not_served_as_declared`](../crates/evidence-plugin/src/two_node_e2e.rs)). CI: job "two nodes, stock mesh-llm" (nightly on `main`, and on this PR's run). |
| Chat completions | streamed, free | **yes** | **yes** | The `chat-stream` case: `stream: true` with `include_usage`, the stream asserted to reach `[DONE]`, one `requested` and one `served` half with one request digest and one response digest. Same job. |
| Chat completions | paid | no, not proven | no, not proven | Unit tests only: a paid exchange's bundle ([`deal_receipt.rs:1191`](../crates/evidence-plugin/src/deal_receipt.rs)), a paid failed exchange ([`provider_receipt.rs:510`](../crates/evidence-plugin/src/provider_receipt.rs)). The lab hand run [#503](https://github.com/Mesh-LLM/capsules-plugin/issues/503) is open. Gap [#621](https://github.com/Mesh-LLM/capsules-plugin/issues/621). |
| Completions, responses, Anthropic messages | each streamed and not, free | **yes** (see the gaps) | **yes** (see the gaps) | The `completions`, `completions-stream`, `responses`, `responses-stream`, `messages` and `messages-stream` cases: each side seals exactly one half of each, and a streamed one is asserted to run to its last event. Two host gaps are held exactly by the check (it fails the day they close): the two `/v1/messages` halves bind different request digests ([#625](https://github.com/Mesh-LLM/capsules-plugin/issues/625)), and a streamed completion's halves and a streamed message's `requested` half carry no response digest ([#626](https://github.com/Mesh-LLM/capsules-plugin/issues/626)). Same job. |
| Completions, responses, Anthropic messages | paid | no, not proven | no, not proven | No paid run. Gap [#621](https://github.com/Mesh-LLM/capsules-plugin/issues/621). |
| Token count (`/v1/messages/count_tokens`), System One (`/v1/systemone`, `/systemone`) and decisions (`/v1/decisions`) | not streamed, free | **yes** | **yes** | The `messages-count-tokens`, `systemone`, `systemone-bare` and `decisions` cases: a chat model answers all four (HTTP 200) and each side seals one half with one request digest. Same job. |
| `/v1/responses/compact` | not streamed, free | **yes** | **yes** | mesh-llm v0.81.0 serves the route (HTTP 200) and each side seals one half (the `responses-compact` case). Same job. |
| Embeddings, rerank, speech, audio transcription and translation, document OCR, image similarity and depth | free | no, not served | no, not served | The host's admission answers 422 ("no served model advertises the required workload"), because a chat model advertises none of these workloads, before any exchange exists (`network/openai/workload_routing.rs:60-70, 299`). The matrix asks each (`embeddings`, `rerank`, `audio-speech`, `audio-transcriptions`, `audio-translations`, `documents-ocr`, `images-similarity`, `images-depth`) and asserts the 422 and that neither side sealed anything. These types are sealed only by a node serving a model with that workload; no such model runs in CI, so those cells stay open until one does. |
| Realtime (`/v1/realtime`, a WebSocket session) | session | no, upstream | no, upstream | The ingress hands the upgrade to a relay and returns (mesh-llm `ingress.rs:1608-1622`); `ingress/realtime_relay.rs` forwards bytes and uses no `OpenAiExchangeEnvelope` or exchange publish, so no terminal event exists for either side to seal. Gap [#617](https://github.com/Mesh-LLM/capsules-plugin/issues/617) records it: the run does not probe a WebSocket by POST. |

## 2. Split across nodes

| Request type | Mode | Buyer | Provider | Proof or gap |
|---|---|---|---|---|
| Any | any | no, not proven | no, upstream | No host emits `skippy.stage.v1` ([`split_stage.rs:19`](../crates/evidence-plugin/src/split_stage.rs), [design section 8](DESIGN-split-stage-records.md)). A split request is one exchange between the requester and the coordinator; the other stage nodes seal nothing for their slice. The plugin's split code has unit tests only ([`split_stage.rs:681`](../crates/evidence-plugin/src/split_stage.rs) onward). Gap [#620](https://github.com/Mesh-LLM/capsules-plugin/issues/620). |

## 3. A plugin endpoint: openai-endpoint (Ollama)

Needs the host half [mesh-llm#3406](https://github.com/Mesh-LLM/mesh-llm/pull/3406) (merged, not in a release: v0.81.0 lacks it), which names the serving plugin and the asker on the terminal event. CI's job "two nodes, mesh-llm main" builds mesh-llm from `main`, resolved at run time and recorded in the job summary; the pinned release must fail it, and does by design. On a stock host the buyer still seals its `requested` halves (the leg waits for both, `scripts/e2e-two-node.sh:520-523`) and the provider seals none, which the CI run requires of the stock release (`scripts/e2e.sh:122-128`, "the provider sealed 0 served halves of the backend's model"): buyer yes, provider no, upstream (`lifecycle_channel.rs:936-955`).

| Request type | Mode | Buyer | Provider | Proof or gap |
|---|---|---|---|---|
| Chat completions | not streamed, free | **yes** | **yes**, with mesh-llm#3406 (not released) | Ollama leg: the `chat` case of its request-type matrix, each side's half once, the provider's token counts equal to Ollama's and the buyer's equal to them when it holds any ([`an_exchange_served_by_an_openai_endpoint_backend_is_sealed_once_by_each_side`](../crates/evidence-plugin/src/two_node_e2e.rs), `ollama_leg` in [`scripts/e2e-two-node.sh`](../scripts/e2e-two-node.sh)). CI: job "two nodes, an Ollama-served model" in [run 49683946416](https://github.com/Mesh-LLM/capsules-plugin/actions/runs/49683946416) (PR [#611](https://github.com/Mesh-LLM/capsules-plugin/pull/611), merged 2026-12-16 UTC) for chat; every case of the request-type matrix in [run 49717838875](https://github.com/Mesh-LLM/capsules-plugin/actions/runs/49717838875/job/153153944938). |
| Chat completions | streamed, free | **yes** | **yes**, with mesh-llm#3406 (not released) | Same leg: the `chat-stream` case sets `stream: true` with `include_usage` and runs to `[DONE]`. |
| Chat completions | paid | no, not proven | no, not proven | Provider: unit test only ([`provider_receipt.rs:397-404`](../crates/evidence-plugin/src/provider_receipt.rs): the bundle finds the served record). No live paid exchange. This row stays open until a live paid request runs. Gap [#621](https://github.com/Mesh-LLM/capsules-plugin/issues/621). |
| Completions, responses (each streamed and not), free | any | **yes** | **yes**, with mesh-llm#3406 (not released) | The leg asks each (`OLLAMA_CASES` in `scripts/e2e-two-node.sh`); both sides seal one half each. CI: job "two nodes, an Ollama-served model" in [run 49717838875](https://github.com/Mesh-LLM/capsules-plugin/actions/runs/49717838875/job/153153944938) (PR [#628](https://github.com/Mesh-LLM/capsules-plugin/pull/628)). Streamed completions: each side's half lacks a response digest, host gap [#626](https://github.com/Mesh-LLM/capsules-plugin/issues/626). |
| Anthropic messages (streamed and not), free | any | **yes**, with a gap | **yes**, with a gap | Both sides seal one half each, but under different request digests, host gap [#625](https://github.com/Mesh-LLM/capsules-plugin/issues/625); streamed messages also lack the requester's response digest, [#626](https://github.com/Mesh-LLM/capsules-plugin/issues/626). Same CI run. |
| `/v1/messages/count_tokens` | free | **yes**, a failed exchange | **yes**, a failed exchange | Ollama answers 503 (it does not implement a token count); each side seals a failed-exchange half bound to the placeholder digest. Same CI run. |
| `/v1/responses/compact` | free | **yes** | **yes**, with mesh-llm#3406 (not released) | Ollama answers 200; both sides seal one half each. Same CI run. |
| Embeddings, rerank, speech, audio transcription and translation, System One and decisions, document OCR, image similarity, depth, image classification | free | no, not served | no, not served | The endpoint advertises the chat workload, so the host's admission answers 422 before the plugin sees the request (`plugin/inference_routing.rs` descriptor, `network/openai/workload_routing.rs`); declared `none:422` and asserted in [run 49717838875](https://github.com/Mesh-LLM/capsules-plugin/actions/runs/49717838875/job/153153944938). |

## 4. Other serving plugins and openai-compatible backends (Flash-MoE, Slotstream, vLLM, LM Studio)

| Request type | Mode | Buyer | Provider | Proof or gap |
|---|---|---|---|---|
| vLLM: chat, completions, responses, messages (each streamed and not), `/v1/responses/compact`, free | streamed and not | **yes** | **yes**, with mesh-llm#3406 (not released) | vLLM 0.35.0 (CPU) behind the openai-endpoint adapter, on the Ollama leg's cases and checks (`E2E_BACKEND=vllm` in [`scripts/e2e-two-node.sh`](../scripts/e2e-two-node.sh)): each side's half once, the provider's token counts equal to vLLM's for chat and completions. `/v1/messages/count_tokens` ends as a failed exchange (503), sealed by each side. CI: job "two nodes, mesh-llm main" in [run 51274065919](https://github.com/Mesh-LLM/capsules-plugin/actions/runs/51274065919). |
| LM Studio | any | no, not proven | no, not proven | LM Studio: not tested in CI (its terms bind on download). |
| Flash-MoE, Slotstream | any | no, not proven | no, not proven | Not tested in CI: both run only on Apple Silicon ([Flash-MoE's build](https://github.com/danveloper/flash-moe/blob/main/metal_infer/Makefile), [Slotstream's requirements](https://github.com/carloslfu/slotstream#requirements)). |

The host's signal and the plugin's sealing path are the same for any plugin that serves a request ([`lifecycle_channel.rs:936-940`](../crates/evidence-plugin/src/lifecycle_channel.rs)), but only a run shows it. Gap: [#627](https://github.com/Mesh-LLM/capsules-plugin/issues/627).

## 5. Virtual models

| Request type | Mode | Buyer | Provider | Proof or gap |
|---|---|---|---|---|
| Any (the outer request) | not streamed, free | **yes**, with mesh-llm#3471 (not released) | **no**: sealed on the asking node only | The node asked seals one record of the virtual model's answer, role `served`, `virtual_model_answer: true`, with no model facts or token counts ([mesh-llm#3471](https://github.com/Mesh-LLM/mesh-llm/pull/3471) publishes it; v0.81.0 lacks it). No peer takes part in that exchange, so no other node holds a record of it. CI: job "two nodes, mesh-llm main" in [run 51267412037](https://github.com/Mesh-LLM/capsules-plugin/actions/runs/51267412037) ([`virtual_model_e2e`](../crates/evidence-plugin/src/main.rs), `virtual_leg` in [`scripts/e2e-two-node.sh`](../scripts/e2e-two-node.sh)). |
| Any (a nested model call a peer serves) | not streamed, free | **yes**, with mesh-llm#3471 (not released) | **yes** | The asking node seals its `requested` record, naming the outer exchange in `parent_exchange_id` and holding no token counts; the serving node seals its `served` record with the counts, and no parent id. Same CI run. |
| Any (a nested model call the node serves itself) | any | no, not proven | no, not proven | The nested call enters the ordinary model routing (`virtual_model/mod.rs:121-123`, `ingress.rs:911-937`), but no run shows one served locally. |

## Related

- [#612](https://github.com/Mesh-LLM/capsules-plugin/issues/612): whether both sides of a request shared through Buzz's Shared compute are recorded (a test to run).
- [#503](https://github.com/Mesh-LLM/capsules-plugin/issues/503): the paid payer/provider hand run on the lab nodes; it feeds the own-engine paid row.

## Keeping this current

A change to what a node serves, what the terminal event names or which run asks which path updates the matching row in the same PR. A cell turns "yes" only when its link is a test or run that asserts that cell. A row that groups request types is split in the same PR as soon as one of them is proven alone, so a yes never covers a type nothing ran.
