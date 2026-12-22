### Fixed

- **The receipt's step text follows the page's unit rule (Mesh-LLM/capsules-plugin#693).** "Invoiced" and "Paid" lines now read whole sats as "N sat" and any other amount as "N msat", the way the receipt page shows the price; before, they always said msat beside a price shown in sats. Reports already signed keep their text.
