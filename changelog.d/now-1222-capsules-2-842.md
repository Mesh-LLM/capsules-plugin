### Fixed

- A paid exchange whose serving model could not be looked up now gets a deal naming the model the
  request asked for, and `doctor` says how many paid exchanges have no deal and why
  (Mesh-LLM/capsules-plugin#845).
- `capsules doctor` asks the console the plugin itself uses, not always port 3131, and says which one
  it asked (Mesh-LLM/capsules-plugin#842).
- `capsules show` finds a request by the reply's `X-Exchange-Id` once the serving node's record is
  here (Mesh-LLM/capsules-plugin#843).
- The "Held by an outside witness" row puts the witness receipt sentence under it, not in a ragged
  column beside its label (Mesh-LLM/capsules-plugin#844).
