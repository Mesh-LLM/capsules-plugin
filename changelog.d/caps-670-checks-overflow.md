### Fixed

- **A record card's Checks box no longer runs its second-column notes past the box at 393 px (Mesh-LLM/capsules-plugin#670).** With a group open on a narrow window, "· checked here" and "node says" ran past the box's right edge, and "node says" sat over the "not checked" chip of the next column. A result's note now drops under its chip, and the chip's padding is trimmed below 640 px so a one-word chip such as "established" stays inside its column. Wide windows are unchanged. Checked in headless Chrome at 393 and 1280 px.
