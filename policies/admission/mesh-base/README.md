# The Mesh base admission pack

`asg/mesh_admission_base/1.0.0`: the operator's allow and deny lists (#55) and the base policy's
five rows (#64) and a witnessed-card row (#349) as an admission pack, decided by capsule-engine's admission evaluator (#178).

The pack is owned by actionstate's pack home,
[`packs/mesh-admission-base/`](https://github.com/action-state-group/actionstate/tree/main/packs/mesh-admission-base):
its source and compiled output are there, and a change to the pack is made there.

This folder holds only the plugin's pinned copy:

- `pack-definition.json`: the pack home's `compiled/pack-definition.json`, byte for byte. The plugin
  embeds and loads it (`crates/evidence-plugin/src/admission/base.rs`), so a build needs no network.
  It is pinned by `PACK_ID` and `DEFINITION_DIGEST`.
- `actionstate.sha`: the actionstate commit the copy was taken from.

`scripts/check-mesh-base-pack.sh` fails CI when that commit is not on actionstate's `main`, or when
the copy or `DEFINITION_DIGEST` is not that of the definition at it.

## Taking a new definition

After the change has merged in actionstate, write that commit's full SHA to `actionstate.sha`, copy
its `packs/mesh-admission-base/compiled/pack-definition.json` here, and set `DEFINITION_DIGEST` in
`base.rs` to the file's SHA-256. Until then the check above fails. A threshold change also changes
the constants in `base.rs`, which `the_packs_rows_are_base_1s_with_its_thresholds` holds equal to
the pack's.

## The verdict rows (#289)

`verdicts_corroborated` and `verdicts_contradicted` read the verdicts a peer publishes about itself
in its Service History over the last 4 closed weeks (the engine's `card.verdicts_corroborated` and
`card.verdicts_contradicted`, evidencebook#1954). Both are recorded and decide nothing; a peer that
publishes no verdict counts reads `not_read`, which `missing: NO` does not count against it.
