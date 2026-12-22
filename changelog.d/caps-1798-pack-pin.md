### Changed

- **The Mesh base admission pack is owned by the pack home (actionstate#1798).** `packs/mesh-admission-base/` in actionstate is now the pack's source; the plugin keeps only its compiled `pack-definition.json`, a byte-exact copy at the commit `policies/admission/mesh-base/actionstate.sha` names, which CI checks. The definition and its digest are unchanged, so a node decides as before.
