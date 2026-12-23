### Changed

- **A request that gets no answer in the two-node end-to-end run now leaves evidence.** The run dumps the threads of the live nodes and the Ollama server, keeps the Ollama server log, and waits past the host's 300 s retry so the hung request does not fail the next case.
- **The end-to-end run's downloads are tried three times**, 60 s and 180 s apart, with the checksums kept.
