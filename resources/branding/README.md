# AegisCare brand assets

Original AegisCare artwork: a deep-navy squircle, a shield drawn from two
cyan-to-violet gradient strokes, a tilted orbit ring and a near-white check.
These files are generated — do not edit them by hand.

| File | Use |
|---|---|
| `aegis-1024.png` | high-resolution master (stores, documentation) |
| `aegis-512.png` | About screen, website, large packaging art |
| `aegis-256.png` | installer and app-store icon |
| `aegis-128.png` | Linux desktop icon |
| `aegis-64.png` | window / taskbar icon |
| `aegis-32.png` | small window / tray icon |
| `aegis.ico` | Windows executable and installer icon (16, 32, 48, 64, 128, 256) |
| `manifest.json` | sizes, byte counts and SHA-256 for every generated file |

The script also copies `aegis.ico` to `packaging/windows/aegis.ico`. All PNGs
are 8-bit RGBA and transparent outside the squircle.

## Regenerate

```sh
python3 scripts/generate-brand.py
```

No PIL or ImageMagick is required: the 1024 px master is drawn with analytic
signed-distance-field anti-aliasing and box-filtered with premultiplied alpha
for smaller sizes; PNG/ICO encoding is pure Python. The script verifies the
resulting headers and writes `manifest.json`.

## macOS `.icns`

`aegis.icns` is not included. Generate it on macOS by running the same command
there; the script detects `iconutil` or `png2icns` and writes the icon set,
otherwise it prints a notice. Linux/Windows cannot produce `.icns` without
those tools.

## Palette

`#070B14` background · `#3DDCFF → #8B5CF6` accent gradient · `#F8FAFC` mark.
