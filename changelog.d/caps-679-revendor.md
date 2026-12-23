### Fixed

- **The saved receipt page no longer says linked records were checked when none were followed (Mesh-LLM/capsules-plugin#679).** The web UI moves to capsule-viewer 0.43.1 and the receipt page `capsules receipt` writes is regenerated from it. At closure depth 0 both the payer's and the provider's page say linked records were not followed and count that check as not run. The History page names the directory's own witness as "a witness your directory lists as its own".
