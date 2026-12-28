### Fixed

- A peer's `history_card/2` whose checkpoints are in the current CLL form is read instead of refused, and the answer says which form it was, `checkpoint_form` `cll-04` or `cll-01` (#824). What this node serves is unchanged.
