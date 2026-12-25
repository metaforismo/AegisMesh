# Credits and licences for the landing page

The landing page (`site/index.html`) loads only project files: the console's
`assets/css/tokens.css` and `assets/css/base.css`, its typeface, the page's own
`assets/landing/landing.css`, one console capture and the icon. It loads no
script and nothing from another host.

## Third-party files

| Path | What it is | Licence |
|---|---|---|
| `assets/fonts/b612-regular.woff2`, `assets/fonts/b612-bold.woff2` | B612, the typeface shared with the console (`assets/css/base.css` declares it). Copyright (c) 2012, AIRBUS; <https://github.com/polarsys/b612>. Subset with fontTools. The name in `assets/brand/aegismesh-lockup*.svg` is drawn from the bold's outlines. B612 is a trademark of The Eclipse Foundation | Eclipse Distribution License v1.0 (BSD-3-Clause text), copied in `internal/consoleui/third_party/b612/LICENSE`; review in `docs/license-policy.md` |

Until 2026-11-30 the page vendored four MIT stylesheets from the
tasteskill design kit (v2.5.1, `assets/landing/kit/`); a rebuild removed them.

## Project material

| Path | What it is | Licence |
|---|---|---|
| `assets/landing/img/session-*.webp` | One console screen, in light and dark, wide and phone | Apache-2.0, part of this project |
| `assets/landing/share.jpg` | The page's own first screen (1440×900, light) at 1200×750, for link previews | Apache-2.0, part of this project |
| `assets/landing/landing.css`, `assets/landing/icon.svg`, `assets/css/*.css`, `assets/brand/*.svg`, the inline brand mark | The page CSS, the console's stylesheets and the brand mark (a net closed around a lure) | Apache-2.0, part of this project |

## Where the drawings come from

Every visit on the page is synthetic and comes from
`aegismesh demo --console --seed small`, read through the console API. The
seeded history is the same on every run, so the page and a reader's own demo
show the same visits; only the dates move.

| Drawing | Data |
|---|---|
| The visit (first screen and step by step) | Session of `203.0.113.226` with 15 events, 11 of them steps: order, times, rule ids and severities from `/api/v1/sessions/{id}`; replies from the demo's own decoys. Pauses under 1.8 s are drawn as 1.8 s; under 1200 px steps are evenly spaced |
| Sixteen sources | The campaign that session belongs to (`/api/v1/campaigns/{id}`): 17 sessions, their `step_marks`, laid out by the console's `campaignLayout` |
| The week | The 125 seeded sessions of `/api/v1/sessions?window=7d` and the 2,000 seeded events of `/api/v1/events` in steps of three hours, laid out by the console's `fieldLayout` and `laneRipples`; the demo's one live loopback session is left out. Two drawings: from 960 px, and below it with the names inside the lanes |

The drawings are inline SVG. `scripts/landing-page/build.mjs` writes the whole
page from `page.html` (the words) and `visits.json` (these visits), both beside
it. Edit those, not `site/index.html`. If `internal/demoseed` changes its
output, the visits must be taken again: the top of the script says how.

## Captures

| File | Console route | Taken |
|---|---|---|
| `session-light.webp`, `session-dark.webp` | that session's story, 1280×800 at 2x | 2026-12-22, demo `--seed small`, `demo-admin` |
| `session-phone-light.webp`, `session-phone-dark.webp` | the same, 390×800 at 1.87x | 2026-12-22, same run |

## Not used, and why

- **Photographs and stock images.** None. The page shows the product instead.
- **Third-party logos and icons** (Ollama, OpenAI, MITRE, OWASP). None. Product names appear as
  text only; they are trademarks of their owners.
