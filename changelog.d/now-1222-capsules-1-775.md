### Fixed

- **A record push refused before the other node knows this node's key is sent again (Mesh-LLM/capsules-plugin#775).** The push at completion that is refused `signature_unverified` is resent after 35, 60 and 120 seconds, then dropped; at most 64 wait at once, and a restart drops them. The first exchanges after a peer appears no longer stay unconfirmed for that reason alone.
