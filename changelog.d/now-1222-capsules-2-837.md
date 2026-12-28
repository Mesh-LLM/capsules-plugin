### Fixed

- A report's "Invoiced" and "Paid" lines now use msat whenever the amount billed or agreed is not a
  whole number of sat, so a receipt no longer shows "1 sat" beside "1,000 msat"
  (Mesh-LLM/capsules-plugin#837). Reports already signed keep their text.
