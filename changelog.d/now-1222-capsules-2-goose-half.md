### Removed

- The check of a Goose node's deal half is gone: `receive_deal_half` now refuses every call, saying why. Version 0.1.33 was the last to check a `goose-deal-half/1` file. A current Goose deal is x-deal-v1, which writes no half file and is checked by `deal receive`. Halves already held stay on disk (#860).
