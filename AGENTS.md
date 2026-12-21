# AGENTS.md

`capsules` is a [mesh-llm](https://github.com/Mesh-LLM/mesh-llm) plugin: a Rust
executable that keeps a signed, hash-chained record of every exchange a node
serves or asks for, plus a TypeScript Evidence page (`web-ui/`). `README.md`
says what it is for; `INSTALL.md` installs it; `CONTRIBUTING.md` is the rule set.

## Read a node's Evidence from a terminal

Use the skill in `skills/capsules-evidence/SKILL.md`; it is the one copy of those
commands (`capsules list`, `summary`, `show`, `receipt`, `doctor`, `ops`). Run
`capsules --help` for the shipped text. The terminal commands only read the node's
files (`doctor` asks the running node); mesh-llm starts the plugin itself as the
server, so never start it by hand.

Operations that change records (`evidence_delete_stored_text`,
`evidence_rebuild_index`, `evidence_start_new_history`) run only with
`--input '{"confirm": true}'`; ask the person before sending it.

## Build and check

The Rust crate is `crates/evidence-plugin` (no workspace at the root).

```bash
(cd crates/evidence-plugin && cargo build --locked --bin capsules)   # target/debug/capsules there
scripts/check-touched.sh          # pre-push: key scan, then what your change touches
scripts/check-touched.sh --plan   # print what it would run
scripts/check.sh                  # every CI step, e2e included (fixed ports)
```

## Rules for changes

- Sign every commit off with `git commit -s`; pull requests only, `main` is protected.
- Add a `changelog.d/<name>.md` entry (see the files there for the shape).
- Never commit keys, tokens, ledgers or data directories (`scripts/no-keys.sh` fails CI on them).
- The plugin's id stays `capsules`.
- Change `skills/capsules-evidence/SKILL.md` in the same pull request as any change to the
  commands, flags, exit codes or output it describes, and run each command you touched as written.

## Failures

A failed terminal command exits non-zero (1 failed, 2 wrong usage, 3 no such request or an
id that names more than one); with `--json` an error from a listed command is
`{"error": {"code", "message"}}` on stderr (an unknown command prints plain text, exit 2). The structured
failure object for every product surface is tracked in
[capsule-evidence#1039](https://github.com/action-state-group/capsule-evidence/issues/1039).
