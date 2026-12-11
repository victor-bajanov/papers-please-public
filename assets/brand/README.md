# Papers Please brand assets

The logo is **The Polite Comma**: a speech bubble holding a pause (two dots and a coral comma), next to the wordmark "papers, please". It was chosen on 2026-12-08 from 24 candidates in four directions, then a drill-down. The exploration and its generator scripts are in a separate working folder (`papers-please-brand`) outside this repo.

Take the logo from this folder, not from the approvals site's source.

## Files

| File | What | Use it for |
|---|---|---|
| `logo.svg` | Lockup (mark + wordmark), for light grounds | documents, slides, README headers on white |
| `logo-dark.svg` | Lockup, own version for dark grounds | anything on black or dark grey |
| `logo-auto.svg` | Lockup that switches itself with `prefers-color-scheme` (inline `<style>`) | web pages that follow the system theme; the approvals site header |
| `mark.svg` | The bubble alone, for light grounds | avatars, small placements |
| `mark-dark.svg` | The bubble alone, for dark grounds | as above, on dark |
| `mark-auto.svg` | The bubble alone, switching with `prefers-color-scheme` | favicons (`<link rel="icon" type="image/svg+xml">`) |
| `app-icon.svg` | The bubble on a cream square | source for app and home-screen icons |
| `app-icon-180.png`, `-192.png`, `-512.png` | `app-icon.svg` rendered at those sizes | Apple touch icon (180), PWA manifest (192, 512) |

The lockups' wordmark is SVG `<text>` set in the system UI font (bold, tracking −3). It is not outlined, so it renders in the viewer's system font.

## Colours

| Role | Light ground | Dark ground |
|---|---|---|
| Bubble | `#1C1A19` | `#FFF8F2` |
| Dots | `#FFF8F2` | `#1C1A19` |
| Comma in the bubble | `#FF5A3C` | `#EE4426` |
| Wordmark | `#1C1A19` | `#F4EEE8` |
| Wordmark comma | `#FF5A3C` | `#FF7A5E` |

The site's web manifest uses `#1C1A19` as its theme colour and `#FFF8F2` as its background.

## Where the approvals site uses them

`packages/approval/src/site/brand.ts` (the favicon and the header logo) and `packages/approval/src/site/icons.ts` (the PNGs, base64) are copies of these files. `packages/approval/test/site/brand-assets.node.test.ts` checks that they match. After changing a file here, copy it there too.

To re-render the PNGs after changing `app-icon.svg`:

```sh
for s in 180 192 512; do
  inkscape app-icon.svg --export-type=png --export-filename=app-icon-$s.png --export-width=$s --export-height=$s
done
```
