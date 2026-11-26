# Optional skin assets

The rebuild draws its entire UI with egui primitives, so no skin files are
required. If you supply your own artwork, drop PNG files here (or in the
installation's `skin/` directory):

| File | Purpose |
|---|---|
| `logo.png` or `<skin>_logo.png` | Small logo shown in the top bar. |
| `background.png` or `<skin>.png` | Optional full-window background tinted over the dark navy shell. |

`<skin>` is the value selected in **Settings → Skin** (`classic`, `readable`,
`public`, …). Files are decoded with the `png` crate. Missing, unreadable or
unsupported PNGs are ignored and the vector fallback is used. Do not copy
IObit's proprietary `.dll` Qt resource containers into this directory.
