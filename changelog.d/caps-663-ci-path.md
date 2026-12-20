### Fixed

- **The settlement report CI job builds capsulectl-book from its new path (Mesh-LLM/capsules-plugin#663).** evidencebook moved the book plugin to `report/go`; the job now reads its Go version from and builds in that module instead of the old `capsulectl/cmd/capsulectl-book`, so it passes again on every PR.
