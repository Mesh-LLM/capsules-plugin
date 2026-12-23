# Mesh default disclosure

The disclosure pack a node's signed `disclosure-pack/0` member starts from
(`crates/evidence-plugin/src/commitment.rs`, `Policy::pack`): the registered
answers and budget window of each tier. The node adds the definition digests
and `settings` its switches give, and removes what they turn off.

The pack is owned by actionstate's pack home, `packs/mesh-default-disclosure/`:
a change to it is made there. `compiled.json` is that pack's
`compiled/compiled.json`, byte for byte.

`actionstate.sha` names that commit; `scripts/check-disclosure-pack.sh` compares.
