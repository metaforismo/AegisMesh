# Credits and licences for the landing page

The landing page (`site/index.html`) loads only project files: the console's
`assets/css/tokens.css`, its own `assets/landing/landing.css`, the console
screenshots below and the icon. It loads no script and nothing from another
host.

## Third-party files

| Path | What it is | Licence |
|---|---|---|
| `assets/fonts/b612-regular.woff2`, `assets/fonts/b612-bold.woff2` | B612, the typeface shared with the console (`assets/css/base.css` declares it). Copyright (c) 2012, AIRBUS; <https://github.com/polarsys/b612>. Subset with fontTools. The name in `assets/brand/aegismesh-lockup*.svg` is drawn from the bold's outlines. B612 is a trademark of The Eclipse Foundation | Eclipse Distribution License v1.0 (BSD-3-Clause text), copied in `internal/consoleui/third_party/b612/LICENSE`; review in `docs/license-policy.md` |

Until 2026-11-30 the page vendored four MIT stylesheets from the
tasteskill design kit (v2.5.1, `assets/landing/kit/`); the rebuild removed them.

## Project material

| Path | What it is | Licence |
|---|---|---|
| `assets/landing/img/console-*.webp` | Screenshots of the AegisMesh operator console, taken from the development mock (`internal/consoleui/devserver/mock-server.mjs`) with its synthetic data: documentation-range addresses (RFC 5737, RFC 3849), `.example` names and invented markers. 2x pixels; `*-phone.webp` are crops for narrow screens | Apache-2.0, part of this project |
| `assets/landing/share.jpg` | The landing page's own first screen at 1200×750, for link previews | Apache-2.0, part of this project |
| `assets/landing/landing.css`, `assets/css/tokens.css`, `assets/icon.svg`, `assets/brand/*.svg`, the inline brand mark | The page CSS, the console's design tokens and the brand mark (a net closed around a lure) | Apache-2.0, part of this project |

## Captures

| File | Console route (mock, `--fleet none`, analyst) | Taken |
|---|---|---|
| `console-overview*.webp` | `#/overview`, 1440×900 | 2026-11-30 |
| `console-investigation*.webp` | an investigation workspace, content column | 2026-11-30 |
| `console-inbox*.webp` | `#/inbox`, left 800px | 2026-11-30 |
| `console-session-timeline*`, `console-decoys*`, `console-honeytokens*`, `console-campaign*`, `console-techniques*`, `console-event*` | session timeline, decoy catalog, honeytokens, campaigns, techniques, event detail | 2026-11-23 (crops without the top bar, still current) |

## Not used, and why

- **Photographs and stock images.** None. The page shows the product's own console instead.
- **Other web fonts.** None. OFL-only fonts are not in the licence set allowed by
  `docs/license-policy.md`.
- **Third-party logos and icons** (Ollama, OpenAI, MITRE, OWASP). None. Product names appear as
  text only; they are trademarks of their owners.
