# Design system and console UI

The operator console (`internal/consoleui`) and the project site (`site/`)
share one set of tokens, one typeface and one way of drawing a visit. This
document is the written reference. [`site/design-system.html`](../site/design-system.html)
shows the tokens and components rendered. Earlier designs are recorded in
[design-history.md](design-history.md); nothing there is a rule for new work.

Contents: [concept](#concept-the-field) · [files](#files) ·
[principles](#principles) · [tokens](#tokens) · [the drawing](#the-drawing) ·
[layout and navigation](#layout-and-navigation) ·
[page skeleton](#page-skeleton) · [components](#shared-components) ·
[screen rules](#screen-rules-that-must-hold) · [wording](#wording) ·
[motion](#motion) · [accessibility](#accessibility) ·
[security rules](#console-security-rules) · [brand](#brand) ·
[landing page](#landing-page) · [mock](#running-the-mock) ·
[testing](#testing)

## Concept: the Field

AegisMesh sets out decoys and records who comes near. So the main object of
the product is a picture of that: **the Field**. Each decoy is a horizontal
lane, time runs left to right, and each visit is a **track** across the lanes
it touched. The same drawing appears at four scales (see [the
drawing](#the-drawing)). It is the one bold element; everything around it
stays quiet.

The colours come from painted duck decoys: fog and feather greys with a green
cast, the drake's bottle green, the blue wing patch, the yellow bill, plum and
chestnut. Light is designed first. Dark is a pine green, not black.

## Files

| Path | Role |
|---|---|
| `internal/consoleui/static/assets/css/tokens.css` | Every colour, size, radius, duration and curve, light and dark |
| `.../css/base.css` | `@font-face`, reset, document type, focus ring, `.visually-hidden`, skip link, reduced motion |
| `.../css/components.css` | Pieces two screens or more can share, the drawing included |
| `.../css/app.css` | The console frame and the layout of each screen |
| `.../assets/fonts/b612-{regular,bold}.woff2` | The typeface |
| `site/assets/css/{tokens,base,components}.css`, `site/assets/fonts/` | Byte-identical copies for the site. `webtest/site.test.mjs` fails if they drift: edit the console file, then copy it over |
| `site/assets/css/site.css` | Layout of the reference page only |
| `site/assets/landing/` | The landing page's own stylesheet and images (see [Landing page](#landing-page)) |
| `.../assets/js/lib/` | Pure logic with no DOM. `track.js` (the drawing's geometry), `visit.js` (words for a visit), `coverage.js` (what a figure covers), `address.js` (this machine, a private network), `summary.js`, `presence.js`, `playbook.js`, `route.js`, `perms.js`, `settings.js`, `taxonomy.js`, `format.js`, `loss.js`, `motion.js` and others |
| `.../assets/js/ui/` | Builders that make DOM: `components.js`, `shell.js`, `track.js` (draws the drawing), `eventlog.js`, `listpane.js`, `icons.js`, `skeletons.js` and others |
| `.../assets/js/screens/` | One module per screen; `index.js` is the registry |
| `internal/consoleui/devserver/` | The mock API (development only, never shipped) |
| `internal/consoleui/webtest/` | UI tests (`node --test`) |

There is no build step and no npm dependency. The console is plain HTML, CSS
and ES modules embedded in the binary with `go:embed`. The only third-party
files in it are the two font files.

## Principles

1. **Evidence is never interface.** Every string the API marks as
   attacker-controlled (paths, previews, user agents, tool names, summaries,
   source keys) is shown in the evidence label: monospace on the bill-yellow
   background, exactly as received, and only ever as a Text node. That
   background is used for nothing else.
2. **Never colour alone.** Severity is a five-step meter plus a word.
   Classification is a shape (circle, diamond, triangle) plus a word. State
   badges differ in shape as well as colour. A track's severity is its weight
   before it is its colour.
3. **Neutral numbers.** A change against the previous window is written in
   ink, not red or green. More observations are not "bad".
4. **The answer first.** A page title says what the operator wants to know,
   with the server's own number, not the name of the screen.
5. **Draw only what the API returned.** A listed visit has no steps, so no
   step marks are drawn for it. A sample says how many of how many are drawn.
   A missing number is said to be missing, never zeroed.
6. **Honest copy.** Events are observations, not incidents. A reading of
   behaviour is not a verdict. Recommendations are proposed, not executed. A
   limit that changes how a number reads stays next to the number.
7. **Default to removing.** Standing notices and hints are not in the page
   body. They are in the page's "About this data" panel.

## Tokens

All tokens are in `tokens.css`. Components use tokens, never literal
colours, curves or durations.

### Type

One family, **B612**, drawn for cockpit displays. It has two weights, so
`--weight-regular` and `--weight-medium` are the regular and
`--weight-semibold` and `--weight-bold` are the bold; `font-synthesis: none`
keeps the browser from faking others. `--font-display` is the same family.
Monospace (`--font-mono`, the system's) is only for evidence, ids, addresses
and commands. Never write a family name in a component: use the three tokens.

| Token | Size | Use |
|---|---|---|
| `--text-xs` | 12px | Axis labels, table meta, chips |
| `--text-sm` | 13px | Tables and controls |
| `--text-md` | 15px | Body |
| `--text-lg` | 20px | Section titles, figures |
| `--text-xl` | 32px | The page title (the answer) |
| `--text-2xl` | 56px | Defined; no rule uses it at present |

Nothing on screen is smaller than 12px (`webtest/style.test.mjs`). Numbers are tabular
(`font-variant-numeric: tabular-nums` on the body). Ids and code use a
slashed zero. No capitals-only labels.

**The font files and their licence.** `b612-regular.woff2` and
`b612-bold.woff2` are Latin subsets of the upstream fonts
(<https://github.com/polarsys/b612>), Copyright (c) 2012, AIRBUS, used under
the Eclipse Distribution License v1.0 (the BSD 3-Clause text). The full
record (source commit, checksums, the other licences named upstream) is in
[license-policy.md](license-policy.md#typeface-review-2026-12-21); the licence
text is in `internal/consoleui/third_party/b612/LICENSE` and the notice in
`NOTICE`. `internal/consoleui/embed_test.go` pins both checksums and fails on
any other font file, so changing a font means a new review.

B612 draws parentheses almost as square brackets, so its `unicode-range`
leaves `(` and `)` to the next face. That next face, `"B612 fallback"`, is a
local Arial (or Liberation Sans, Arimo) scaled to B612's width and line
height, so text does not move when the font arrives.

### Colour roles

| Role | Token | Light | Dark |
|---|---|---|---|
| Canvas (the page, "fog") | `--color-canvas` | `#e4ebe7` | `#12251f` |
| Surface (what you read or act on) | `--color-surface` | `#fbfdfc` | `#193029` |
| Well (inset: lanes, bar tracks) | `--color-well` | `#d7e1dc` | `#0d1c17` |
| Ink | `--color-ink` | `#10241d` | `#eaf3ee` |
| Secondary ink | `--color-ink-2` | `#3c5149` | `#b9cbc2` |
| Muted ink (never on a well) | `--color-ink-3` | `#566b62` | `#94aaa0` |
| Drake: actions and "you are here" | `--color-accent` | `#0a6249` | `#6fd3ae` |
| Control edge | `--color-border-strong` | `#6f857b` | `#64806f` |
| Interaction (speculum blue) | `--class-interaction` | `#2b5cc4` | `#7fa6ff` |
| Canary invocation (bill) | `--class-canary` | `#b06a00` | `#f2b33d` |
| Correlation signal (plum) | `--class-signal` | `#8a3f86` | `#d98bd3` |
| High severity (chestnut) | `--sev-high` | `#a8431a` | `#f0895a` |
| Critical severity (crimson) | `--sev-critical` | `#b4153c` | `#ff6b87` |
| Evidence background and ink | `--color-evidence-bg`, `-ink` | `#fff1cc` / `#3a2a00` | `#3a2f12` / `#ffe3a3` |

`tokens.css` holds the rest: hover and selected surfaces (`--color-surface-2`,
`-3`, `--color-accent-soft`), info, low and medium severity (`--sev-*`), the
UI state colours (`ok`, `warn`, `danger`, `info`), the drawing's neutral lines
(`--track-quiet`, `--track-medium`, `--lane-ripple`) and chart lines.

Rules:

- **Drake is not data.** It marks actions, the current place and focus. A bar
  that is only a quantity uses `--track-quiet`.
- **State colours describe the interface only.** They are never severity and
  never a series. Warnings are chestnut (`--color-warn`), never yellow.
- **Colour follows the thing.** A filter never repaints what is left.
- **Areas are set apart by tone**, not by outlines: canvas, surface, well.
  No border or shadow around a resting area, no gradient, no background
  pattern (`webtest/style.test.mjs`).

### The evidence label

`.evidence` (and its block forms `.code` and `.peek`) is the only place the
bill-yellow background appears; a test fails on any other use. It means
"someone outside wrote this". Build it with `evidence()`; show an event's
summary with `eventSummary()`, which keeps a correlation signal's sentence
(written by one of the console's own rules) as interface text and labels
only what the rule quotes. Text inside an evidence label is isolated
(`unicode-bidi: isolate`), and direction controls in the bytes (U+202A to
U+202E, U+2066 to U+2069, LRM, RLM, ALM) are drawn as small dashed tokens
such as "RLO", with the code point in the tooltip, instead of being applied.
So `invoice\u202Etxt.exe` cannot read as "invoiceexe.txt".

### Measured contrast

WCAG 2 contrast ratios, computed from the token values in `tokens.css` on
2026-12-22. Each cell reads surface / canvas / well unless it says otherwise.

| Pair | Light | Dark |
|---|---|---|
| `--color-ink` | 15.91 / 13.42 / 12.15 | 12.40 / 14.16 / 15.52 |
| `--color-ink-2` | 8.34 / 7.03 / 6.37 | 8.28 / 9.45 / 10.36 |
| `--color-ink-3` | 5.59 / 4.72 / 4.27 | 5.69 / 6.50 / 7.12 |
| `--color-accent` as text | 7.20 / 6.07 / 5.49 | 7.76 / 8.86 / 9.71 |
| Button label on drake | 7.35 | 9.71 |
| Evidence ink on evidence background | 12.38 | 10.51 |
| Drake on `--color-accent-soft` (selected row) | 5.80 | 6.33 |
| State ink on its soft fill (ok, warn, danger, info) | 4.97 or more | 5.07 or more |
| Control edge on surface / surface-2 / canvas (needs 3:1) | 3.87 / 3.61 / 3.26 | 3.25 / 3.04 / 3.71 |
| Severity meter fills, lowest over surface, surface-2, canvas, empty segment | 3.26 or more | 3.55 or more |
| Class marks and track lines, lowest over surface, surface-2, canvas, well | 3.20 or more | 4.83 or more |

The `--color-ink-3` figure on a well in light (4.27:1) is below AA for text,
which is why muted ink is not allowed there.

The method: `webtest/contrast.test.mjs` recomputes every pair the console
relies on, in both themes, and fails below 4.5:1 for text and 3:1 for marks,
control edges and focus. It also checks that the two dark blocks hold the
same values and that dark never applies to print. Add a pair to that test
when a component puts a colour somewhere new.

### Classification series

Interaction, canary invocation and correlation signal are three fixed hues
with three fixed shapes (circle, diamond, triangle). The same test simulates
protan, deutan and tritan vision (Machado 2009, full severity) and fails if
two of the three come closer than 12 (normal vision) or 6 (simulated) in
OKLab distance times 100. On 2026-12-22 the closest pair measured 17.2 in
light and 14.3 in dark for normal vision, and 10.7 and 6.8 simulated. The
shape and the word are still the required cues.

### Space, shape, layers

- Space is a 4px grid, `--space-1` (4px) to `--space-16` (64px).
- Radii: `--radius-xs` 3px labels and chips, `-sm` 6px controls, `-md` 10px
  areas, `-lg` 14px dialogs and the palette.
- Page edge `--gutter` 24px (16px at 45rem and below); content stops at
  `--content-max` (110rem). Title, drawing and tables share the left edge.
- Shadows belong only to what floats: `--elev-2` (menus, popovers, tooltips,
  toasts, the field's hover card) and `--elev-3` (dialogs, the side panel,
  the palette, the phone tab bar).

### Icons

One set in `ui/icons.js`, drawn on a 16-unit grid with a 1.5 stroke, round
caps and joins, in `currentColor`. Sizes are tokens: `--icon-xs` 12,
`--icon-sm` 14, `--icon-md` 16, `--icon-lg` 20. An icon sits beside a word,
or its button has an `aria-label`. Icons are `aria-hidden`.

### Theme

Light by default, dark when the system prefers it, and an explicit
`data-theme="light|dark"` on `<html>` wins both ways. Both dark blocks are
screen-only, so print is always light. In the console the choice (System,
Light, Dark) and row density (Comfortable, Compact) are in the account menu
and in Settings, Preferences. The theme is saved to the account when the
server offers `/me/preferences`, in this browser otherwise, and always copied
to the browser so the next load starts right. The palette's "Switch color
theme" cycles the three.

## The drawing

`lib/track.js` turns data into geometry (pure); `ui/track.js` draws it.

| Scale | Where | What it shows |
|---|---|---|
| **Field** | The Field screen | Every recent visit across the decoys on one time axis |
| **Campaign** | Campaigns and a campaign | The shared route, then each visit on the same steps (`ui/playbook.js`) |
| **Session** | A visit's story; compact in the pane, on an event and in a case | One track, step by step |
| **Glyph** | Table and list rows, the digest, hover cards | The visit at 72×20: which surfaces, how it reads, severity, canary |

A source's page and row also lay its visits along a time axis
(`ui/presence.js`).

### Grammar

- **Vertical** position is the decoy or surface. The Field has one lane per
  decoy up to eight, then one per surface. The glyph always has four lanes in
  the order HTTP, MCP, SSH, TCP, so shapes compare between rows.
- **Horizontal** position is time.
- **Weight** is the highest severity. Only high and critical leave neutral
  ink. The severity word is always available beside the drawing.
- **Texture** is the automation reading: even dashes "reads as automated",
  dash-dot "a possible AI agent", a slightly wavering solid line "a person", a
  plain solid line "no clear reading". It is a reading, never a verdict.
  Where the client changes, each part of the line has the texture of its own.
- **Shapes** are the classes: circle used a decoy, diamond touched a canary,
  triangle a rule linked several steps. A rule's signal is the console's
  conclusion, not a step, so in a session it sits above the lanes and the line
  never passes through it.

The Field draws **visits**; the story and a campaign draw **steps**. That is
why they have different keys:

- On the Field a real visit often lasts seconds, a fraction of a pixel on a
  day. So each visit is a short upright stroke in every lane it touched,
  stacked around the lane's middle; a burst grows tall. Height and colour are
  severity. A visit long enough to have a length gets a tail textured by its
  reading. The upright joining a visit's lanes, and the canary diamond, show
  for named visits and the one pointed at. The pale band behind a lane is the
  decoy's exact event count per time bucket, drawn visits or not.
- In a story, one mark per event; long quiet pauses are cut and drawn dotted.
  A thin upright marks where the client began to call itself something else,
  with that name below the lanes. It is the only addition for a mixed visit:
  pace and reading of each part are text under the drawing.
- A campaign shows the steps every visit took as solid stops and the steps
  only some took as rings. Its visits can be lined up by step or by time.

`trackKey()` adds the "How to read this" popover. Put it near every drawing:
`trackKey('field')` for the Field, `trackKey()` where marks are steps.

### Rules

- **No invented positions.** A session list gives surfaces, first and last
  seen, severity and a reading, not steps. If a response carries only a source
  or an id, draw no glyph.
- **Say what is drawn.** When not every visit fits or was listed, the line
  above the drawing says how many of how many.
- **`correlate` is not a decoy.** The server lists the correlation engine as a
  sensor of kind `correlation`. Read sensors through `surfacesOf()`,
  `decoysOf()` and `isDecoyKind()` (`lib/taxonomy.js`), never raw, when
  counting or listing decoys.
- **Outside text stays HTML.** A source or a step's shape on a drawing is an
  evidence label laid over the SVG, never SVG text.
- **One tab stop per drawing**, arrows inside it, Enter opens. The Field has a
  "Table" button that lists the same visits; a campaign has the same steps as
  a table below the drawing; a story lists every step under it.
- The glyph is `aria-hidden`. The row or card around it carries the words,
  including the duration, which the glyph does not show.

## Layout and navigation

There is no sidebar. A top bar holds five areas; a second row lists the pages
of the current area and, at its right, the screen's page-wide control (usually
the time window). Search, the inbox bell, help, tenant and account are at the
right of the top bar. At 45rem and below, the areas move to a tab bar at the
bottom and the pages become a row that scrolls sideways.

`NAV` in `ui/shell.js` is the single list: the bars, the palette and the
shortcut sheet are built from it. A screen the principal's permissions do not
allow is left out everywhere; an area with nothing left is left out too. A new
screen is an item in `NAV`, a route in `lib/route.js` and a descriptor in
`screens/index.js`.

| Area | Page (route) | Keys | Detail route |
|---|---|---|---|
| Watch | Field (`#/overview`) | `g o` | |
| | Events (`#/events`) | `g e` | `#/events/<id>` |
| | Digest (`#/digest`) | `g b` | |
| Visitors | Visits (`#/sessions`) | `g c` | `#/sessions/<id>` |
| | Sources (`#/sources`) | `g s` | `#/sources/<key>` |
| | Campaigns (`#/campaigns`) | `g m` | `#/campaigns/<id>` |
| | Techniques (`#/techniques`) | `g t` | |
| Cases | Cases (`#/investigations`; `?archived=1` the archive) | `g i` | `#/investigations/<id>` |
| | Recommendations (`#/recommendations`) | `g r` | |
| | Inbox (`#/inbox`), only when the server has notifications | `g y` | |
| Decoys | Decoys (`#/decoys`) | `g d` | |
| | Planted bait (`#/honeytokens`) | `g k` | |
| | Sensors (`#/sensors`) | `g n` | |
| | Rules (`#/rules`) | `g u` | |
| System | Posture (`#/posture`) | `g p` | |
| | Node (`#/node`) | | |
| | Fleet (`#/fleet`, experimental) | | `#/fleet/nodes/<id>` |
| | Audit trail (`#/audit`) | `g a` | |
| | Settings (`#/settings`) | `g ,` | `#/settings/<section>` |
| Help button | Guide (`#/guide`) | `g h` | |

Other keys: Cmd or Ctrl+K opens the palette, `?` the shortcut sheet, `/`
focuses the search field on Events and Visits, `j` and `k` move through a
list with a pane, `o` opens the shown item's own page, `x` in the inbox marks
as read and goes to the next unread, Esc closes. In a drawing the arrows move
and Enter opens; on the Field's volume strip Shift with an arrow chooses the
hours the lanes show. Single-letter keys never fire in a text field.

**List and pane.** Visits, Events, Cases, Recommendations and the
Inbox work the same way. From 72rem, choosing a row opens it beside the list
and puts it in the URL (`open=<id>`; Events uses `event=<id>` with
`event_node`), so the address can be shared. Narrower, the list is alone and a
row goes to its own page. Use `createListPane` (`ui/listpane.js`) for a new
one; Visits has its own copy of the same behaviour.

**Filters** are one line above the results, with removable chips; the full
event filter form is behind "All filters".

**Settings** is ten pages in three groups. A page can hold several sections,
and every section keeps its own address, so older links open the right page at
the right place (`PAGES` in `lib/settings.js`):

| Group | Page | Sections (`#/settings/<section>`) |
|---|---|---|
| You | Profile | `profile` |
| | Preferences | `preferences`, `notifications` |
| | Sign-ins and keys | `sessions`, `keys` |
| People | Accounts | `accounts`, `active-sessions` |
| | Roles | `roles` |
| | Sign-in rules | `security`, `sso` |
| Server | Console | `console` |
| | Evidence and detection | `data`, `detection`, `fleet`, `exports` |
| | Records | `history`, `audit-export` |
| | System | `system` |

`#/settings/accounts/<id>` and `#/settings/roles/<id>` (or `/new`) are detail
pages.

**Lines over every screen**, in this order under the bars: the loss notice,
then the organisation's sign-in notice. The loss notice (`lib/loss.js`, from
`GET /node`) appears when the node is losing or has lost evidence, because
every count is then missing something. While the disk is low it cannot be
dismissed; about past losses it can, until the count grows. The Node page
shows the same thing at length, so it is hidden there.

## Page skeleton

```js
ctx.tools?.(segmented({ label: 'Time window', options, value, onChange }));
mount(root,
  pageHead({
    crumbs,                    // detail pages only
    title: 'The answer',       // one h1, with the server's own number
    lead: [...],               // one line; clauses may be links (.lead-link)
    actions: [primary],
    about: [['Heading', 'text or nodes']],   // "About this data"
  }),
  drawingOrList, areas);
```

- **Title:** the answer, from the server's total, never the length of a page of
  results. Example: "785 events in the last 24 hours, about three times the day
  before". The screen's name lives in the navigation and the browser tab.
- **Received text in a title** goes through `evidence()` inside the title
  array.
- **`about`** replaces subtitles, hints and standing caveats. A limit that
  changes how a number reads stays beside the number in a few words
  (`.page-head__qual`), with the long version in the panel.
- **Counts come from the server.** Groups of visits, totals, filters and order
  are asked for, never worked out from the rows a page happens to hold: that is
  how two screens came to give different numbers for one question. If the
  server cannot answer, say so and leave the number out.
- **What a number covers** is said beside it when it is less than the window it
  names: `coverageNote()` in `lib/coverage.js` reads `window_coverage`, and the
  title then says "since Dec 24 02:59 UTC", not "in the last 7 days". "Nothing
  was lost on the way in" and "what can be read here starts at" are two
  different sentences and stay apart.
- **Visitors are one number** on every screen that names them. The server's
  `visitors` counts them from its memory over the whole window
  (`readVisitors()` in `lib/coverage.js`); a list that can open fewer says how
  many. Memory figures and figures from the analysis sample are never added.
- **Every figure of a longer window carries its start** when it does not cover
  all of it, beside the figure and not only in the title.
- **Comparisons** with the window before are made only when both windows can be
  read in full (`mayCompare()` in `lib/coverage.js`).
- **Events** in a title are what visitors did (`visitor_events`). Signals the
  rules wrote are counted apart, and the event log, which lists both, says so.

**Surfaces.** The title, drawings and side columns sit on the canvas. The
lists and tables people act on sit on a surface (`.area` with `.area__head`,
or `.panel`). Inset things use the well. A page is one or two areas and the
rest directly on the canvas. Hairlines only between rows.

**Layouts:** `.split` (two areas), `.band` (quiet columns on the canvas),
`.listdetail` with `.vrows` and `.pane`, `.story-layout` (wide column and a
side column), `.facts` (label over figure). One-column grids need
`grid-template-columns: minmax(0, 1fr)`, or a long name widens the page.

**States.** Every screen has loading, empty and error states. A screen that
resolves within 140ms swaps straight in; a slower one shows a skeleton shaped
like it (`ui/skeletons.js`), which then stays at least 200ms. An empty list
that is normal says so and offers a next step. A failed screen keeps its
heading (`failureState`). An endpoint an older server lacks
(`isMissingEndpoint`) is said plainly, or the part is left out.

## Shared components

| Builder (`ui/components.js` unless noted) | Class | Notes |
|---|---|---|
| (markup) | `.btn`, `--primary`, `--ghost`, `--quiet`, `--danger`, `--sm`, `--icon` | One primary per view. Destructive actions are never filled |
| `segmented` | `.segmented` | A choice of a few values (`aria-pressed`) |
| `inputField`, `selectField` | `.field`, `.input`, `.select` | Always a visible `<label>`; errors use `aria-invalid` |
| `sevChip` | `.sev` | The only way severity is shown. No severity is an empty meter with "No finding". Signals have the severity of their rule; "Signal" stands in only when an older server gives none |
| `clsChip`, `glyph` | `.cls`, `.glyph` | Shape plus word |
| `badge` | `.badge--{ok,warn,danger,info,neutral}` | System state; each kind has its own dot shape |
| `chip`, `chipList` | `.chip`, `.chip-row` | Ids in one line: the first few, then "+N" naming the rest |
| `sourceName`, `scopeChip` | `.srcname`, `.chip--scope` | A source wherever one is named, with "This machine" or "Private network" beside such an address. `brief` is for log rows: a shorter word, the full one read out |
| `evidence`, `eventSummary` | `.evidence` | See [the evidence label](#the-evidence-label) |
| `seal` | `.seal` | An integrity result |
| `copyable`, `copyButton` | `.copyable`, `.copy` | The icon becomes a check; a polite status says what was copied |
| `filterChip` | `.fchip` | Name, value, remove link; evidence values keep the label |
| `panel` | `.panel` | A titled surface; `.area` is the same idea without the builder |
| `kv` | `.kv` | Label and value pairs; empty is "—" |
| `barList` | `.bar-list` | Share within one measure; the number is the record |
| `table` | `.table` | Stacks into rows of label and value at 45rem and below; scrolls in its own wrapper rather than widen the page. Only tables whose rows are all loaded can be sorted |
| `pager` | `.pager` | Stops at 2,000 rows drawn and says how to reach the rest |
| `eventLog` (`ui/eventlog.js`) | `.log`, `.lrow` | One line per event, grouped by day |
| `activityTrace` (`ui/charts.js`) | `.trace` | A decoy's last 24 hours on Sensors; hours that were not loaded are dashed, not empty |
| `banner`, `caveat` | `.banner`, `.caveat` | Use sparingly; most notes belong in `about` |
| `aboutData`, `pageHead`, `breadcrumbs` | `.about`, `.page-head`, `.crumbs` | See [page skeleton](#page-skeleton) |
| `empty`, `errorState`, `failureState`, `loading` | `.state` | An empty state can draw the lanes with nobody in them |
| `toast` | `.toast` | Confirms an action; never the only place an error is shown |
| `seenNote` (`ui/memory.js`) | `.seen` | "First visit since Dec 18" or "Seen before, first on Dec 20, 5 visits", with one stroke or one after others. The words come from `lib/memory.js`; nothing is drawn when the memory cannot tell |
| `visitStrip` (`ui/presence.js`), `historyStrip` (`ui/history.js`) | `.vstrip`, `.history` | When a visitor was here: over the window in a list, over the time the memory covers on its pages |
| `caseMark`, `caseLines` (`ui/case-mark.js`) | `.casemark`, `.incase` | "Open case: …" beside an address that already has one. `cases: null` says nothing, which is not "no case" |
| (markup, `screens/overview.js`) | `.begin` | "Begin here" on the Field, above the first group under "Worth a look": what to do about it, and the address file it takes |
| (markup, `screens/sources.js`) | `.near` | This machine and private networks, listed apart from the visitors and still counted |
| `openDialog`; `confirmAction` (`ui/settings-kit.js`) | `.dialog` | Native `<dialog>`. One that only informs has its close button in the head (`.dialog__head--close`) |
| `createDrawer` (`ui/event-drawer.js`) | `.drawer` | One event over the story that listed it |
| `anchorPopover`, `helpTip` | `.menu`, `.tip-pop` | Native popovers growing from their button |
| `downloadMenu` (`ui/download-menu.js`) | `.exportpop` | Files for one visitor, campaign, case, window or filtered list. Before the click it says how many events or addresses each file holds, its size, what is left out and which format does not fit (`lib/exportplan.js`); after it, what was saved. A refusal names what works instead |
| `openSummary` (`ui/summary.js`) | `.dialog` | A few lines for someone else: the operator's last conclusion first, then facts, then what was not checked |
| `installPeek` | `.peek` | The full value of truncated evidence, on hover and focus |
| (shell) | `.shell__top`, `.subbar`, `.tabbar`, `.loss-bar`, `.notice-bar` | The frame |

**One way to format.** Counts go through `formatCount`, durations through
`formatDurationMs`, bytes through `formatBytes`; a change of ten times or more
reads as a multiple (`formatChangeRatio`). Table times are relative with the
absolute time on hover and for assistive technology (`timeEl(…, { relative:
true })`). Times are UTC unless the operator chooses local time, and then each
absolute time carries its offset. Lists come from the server paged; a paged
list appends and never redraws the rows above.

## Screen rules that must hold

These are behaviour rules that outlive any layout.

- **Permissions** (`lib/perms.js`) decide what is listed and offered. A screen
  without permission says which one is missing. This is a convenience: the
  server enforces, and every 401 and 403 is answered in place.
- **Confirmations.** `confirmAction` states the consequence in one sentence,
  names the target, asks for its name typed (a key, an account, a case) and keeps a
  server refusal inside the dialog. Forms report errors inline with a summary
  that takes focus.
- **What cannot be undone is decided on the record as it is now.** Anything the
  page captured when it was drawn may be old: another tab, a retry or a
  colleague changed it. Before a detach that would go unasked, a permanent
  delete, a role change, an accepted risk or "sign out all others", the record
  is read again past the page's cache (`investigationNow`, `postureNow`, or a
  read that is never cached). Skipping a question needs a state that says
  outright that nothing is lost; unknown, missing or unreadable asks or stops.
  The words beside a thing and the decision about it use the same record.
- **Revoking a key is not ending access.** The dialog counts, at the click, how
  many other keys of the account work, and offers to disable the account
  (`revokeKeyFlow`). A count that could not be read is said as that.
- **Two kinds of client, one visit** (`visitParts` in `lib/track.js`). The title
  says "as 2 kinds of client", the reading says "mixed", and each part has its
  own pace and reading. It never says two people: two tools of one person look
  the same. **Containing** a campaign's steps is not being part of it, and the
  words never swap (`containedView`).
- **Events and signals are counted apart** wherever a case or a file is counted
  (`caseTally`). One number for both is used only when that is all a server
  gives.
- **A number that is a link opens as many things as it says.** The digest's
  readings come from the same count as the filter they open; an older server's
  "automated" is another measure, so it opens nothing.
- **What was typed is not lost silently.** The short summary asks once before
  it is closed with an unsaved conclusion.
- **What a visitor sent** (`lib/sent.js`): the client's name, the prompt and
  tool arguments stand under the event as evidence, not only in the envelope.
- **Never came is not aged out.** A 404 with `not_seen_since` says so; without
  it neither is claimed.
- **A refused live stream is not an outage.** One person can follow events in 8
  pages. The ninth says why and tries again after 1, 2, then every 5 minutes.
- **A key is shown once.** A new API key or enrollment token is one Text node,
  emptied when dismissed or when the page is left. The panel says where to
  sign in with it, and warns when that address opens only on this machine.
- **Optimistic changes roll back** and say why when the server refuses.
  Settings the server owns are not optimistic: the row shows the answer.
- **Live events** are batched per animation frame (at most 40 rows), capped at
  300 rows, and held (up to 500, then counted) while paused, while the pointer
  or keyboard is on the log, while scrolled down and while the tab is hidden,
  so a line never moves while it is read.
- **Notifications are quiet.** The bell's number changes in place, arrivals are
  announced once per quiet spell, and the only toast is one for a critical
  item, at most once a minute, which can be turned off.
- **Evidence of a case** is kept, only in memory, gone or altered
  (`evidenceLedger` in `lib/workspace.js`). The page counts each state, says
  why, and marks an event only when it is not kept. The last copy of an event
  can be removed only by someone who may delete cases (`last_copy`).
- **A case is archived before it can be deleted.** Archived is read-only and can
  be restored. Deleting asks for its title typed and names what is destroyed:
  the page asks the server at the click how many events exist nowhere else
  (`readDeletion`), and says that it could not check when it could not.
- **What memory allows to be said** (`lib/memory.js`). A first visit always
  names the date the memory reaches back to. An unknown says nothing, on the
  screen and to assistive technology. The first of several visits says that its
  visitor came back. A visitor whose events are gone still has a page, which
  says what is left of it.
- **Where to begin** (`whereToBegin`) is one sentence of what to do about the
  most telling group, never a verdict on it. Groups that ask for nothing get
  none.
- **"Fix first"** lists only findings that can be acted on now.
- **The tour never covers the headline.** `tourPlacement` in `lib/viz.js`
  weighs what the box would hide; Return goes on, Escape ends it.
- **The chosen window is kept** from page to page, until sign-out. Signing in
  as somebody else opens that person's first page, not the last one of the
  person before.
- **At most six reads run at once** (`AT_ONCE` in `lib/api.js`), so that a full
  page stays under the server's limit for one session. Nothing is retried by
  itself.
- **Refusals say what to do next.** 409 "busy", 413 "too large" and 429 "too
  many requests" each get a sentence with the wait or the smaller thing to ask
  for (`describeError` in `lib/api.js`, the export menu for files).
- **Real systems.** AegisMesh cannot say whether anything real was reached.
  The Field, the Guide and every summary say that once, with where to look.
- **Accepted risk is not fixed.** It stays listed, says who, why and until
  when, and "Still present".
- **Downloads** take their name from the export plan, checked against a fixed
  pattern (`fileName` in `lib/download.js`); without one the console's own fixed
  names are used. `Content-Disposition` is never read, and files are never
  cached or prefetched.
- **A filter gives two files.** "The visits where it happened" (in a
  list: "The visits filtered here") and "Everything
  these visitors did" are a choice in the panel, each with its own count, name
  and scope.
- **Copy as Markdown** (digest) wraps every server string in an inline code
  span with control, bidirectional and zero-width characters removed.
- **Sign-in** shows the methods `GET /meta` offers. A failed single sign-on
  returns a code that maps to fixed words; provider text never reaches the
  page.
- **Tenants** are shown only when there is something to show, and copy never
  calls the isolation a hard boundary.
- **Fleet** data is self-reported, not attestation, and counted forwarding loss
  is a warning, not a failure.

## Wording

- The title is the answer; sentences are short and in sentence case.
- No capitals-only labels, no eyebrows, no arrows after links, no highlighted
  word in a headline, and no strings of facts joined by middle dots in a page
  (the palette's one-line hints still use them).
- Observations, not incidents. "Reads as automated", never "is a bot". Never
  "attack" or "incident" for what a decoy recorded.
- Buttons say what happens, and the toast uses the same verb.
- A caveat that changes how a number reads stays next to the number, in a few
  words.
- One word for one thing, in the console and in the Guide. Addresses, API names
  and rule texts keep theirs:

  | Word | Means | API |
  |---|---|---|
  | visit | One source's events, close in time | session |
  | source, visitor | The address; a visitor when people are counted | source |
  | case | What you open, assign and close | investigation |
  | planted credential, planted instruction; together "planted bait" | Material that exists only in a decoy | honeytoken, agent canary |
  | decoy tool call | A call to a tool no honest task needs | `canary_invocation` |
  | protocol | HTTP, SSH, MCP, TCP | surface, sensor kind |
  | session | A browser that is signed in, and nothing else | console session |
  | signal | An event AegisMesh wrote about others. Counted apart from what visitors did | `correlation_signal` |
  | sign | One of the things a reading looks for | `actor.signals` |
  | first visit since …, seen before | What the memory of visitors allows to be said. Never "new" or "never seen" | `seen` |
- Dates are written "Dec 18", in every sentence and on every axis, with a time
  where it matters: "Dec 23 15:44 UTC".
- Counted words use `plural()`; comparisons use `compareWords()`.

## Motion

Motion is for feedback, spatial continuity and avoiding jarring changes. It is
never decoration on something used many times a day, and it never holds input.

**Decide in this order:** (1) how often it is seen (100+ times a day or
keyboard-driven: never animates); (2) its purpose (feedback, spatial
consistency, state, a jarring change; "it looks nice" is not one); (3) curve;
(4) duration; (5) how it is interrupted; (6) its reduced variant and pointer
gating, shipped with it.

| Token | Value | Used for |
|---|---|---|
| `--duration-instant` | 100ms | Press feedback, hover colour, a popover leaving, the old screen leaving |
| `--duration-fast` | 160ms | Menus, tips and popovers entering, the new screen entering, toasts leaving |
| `--duration-base` | 220ms | Dialogs, the side panel leaving, the phone notification sheet |
| `--duration-slow` | 300ms | Toasts entering, the side panel entering, a glyph growing into its story |
| `--duration-chart` | 560ms | A drawing inking in from the left, once |
| `--duration-decay` | 1800ms | A live row's highlight fading (colour only) |
| `--ease-out` | `cubic-bezier(0.23, 1, 0.32, 1)` | Anything entering, leaving or answering |
| `--ease-in-out` | `cubic-bezier(0.77, 0, 0.175, 1)` | Things moving while on screen |
| `--ease-drawer` | `cubic-bezier(0.32, 0.72, 0, 1)` | Surfaces from an edge |
| `--ease-color` | `cubic-bezier(0.25, 0.1, 0.25, 1)` | Colour changes |
| `--ease-linear` | `linear` | The spinner only |
| `--motion-shift` | 8px | Route content sliding in the reading direction |
| `--motion-rise` | 6px | The tour, the phone notification sheet |
| `--motion-scale-in` | 0.97 | Dialogs, menus and popovers entering (never from 0) |
| `--motion-scale-pop` | 0.75 | The bell's count appearing |
| `--motion-reveal` | 100% | One-shot reveals, the drawing included |
| `--press-scale`, `--press-scale-sm` | 0.97, 0.94 | Controls and small icon controls while pressed |
| `--color-press` | ink 8% over surface-3 | Rows and list items while pressed |

`--stagger`, `--motion-grow` and `--motion-loop` are also defined (and
neutralised under reduced motion) for entry waves, growing bars and ambient
loops. No rule uses them now: the spinner is the only thing that loops.

Rules:

- **The one signature move** is the drawing inking in once from the left. Its
  first frame is already readable, so a tab that stops painting never shows an
  empty chart. Opening a visit from a row or from the Field keeps it in sight:
  the clicked glyph grows into the story's drawing (a view transition). Add no
  other entrance and no scroll reveals in the console.
- **Never animates:** the command palette and shortcut sheet, `j`/`k` and
  keyboard navigation (`g` sequences, the palette, Enter on a link), filters
  and chips, numbers changing, the bell's count changing, an in-place refresh,
  focus rings, the theme switch.
- **Press feedback everywhere:** every pressable answers on pointer-down.
  Controls scale to `--press-scale` over 100ms. Rows, list items and menu items
  do not scale: they take `--color-press` at once and ease back on release.
- **Popovers** grow from their trigger (`transform-origin` set from the
  button), 160ms in and 100ms out, as transitions, so a second press reverses
  them. Dialogs stay centred.
- **Route changes** by pointer fade the old view out and slide the new one in;
  `::view-transition` has `pointer-events: none`, so a click during it reaches
  the new screen.
- **Properties:** `transform` and `opacity`; colour for short feedback;
  `clip-path` or a mask for one-shot reveals. Nothing animates layout or
  outlines. No `will-change`. Script writes geometry through CSSOM, never
  style attributes.
- **Hover** rules are inside `@media (hover: hover) and (pointer: fine)`, so a
  tap leaves no stuck hover; `:focus-visible` and `:active` work everywhere.
- **Reduced motion is gentler, not none.** One switch: the system's
  `prefers-reduced-motion: reduce` and "Always reduce" in Preferences
  (`html[data-reduce-motion]`) set identical tokens in `tokens.css` and
  identical rules in `base.css`. Travel becomes neutral, press scales become 1
  (the press tone stays), ambient loops would stop, durations shorten, the
  drawing appears at once. Only colour and opacity still ease. Script skips view
  transitions.
- **Enforced** by `webtest/motion.test.mjs`: a keyframe travelling without a
  token, drift between the reduced blocks, a keyword or inline curve, a literal
  duration, `transition: all`, a layout or outline transition, `will-change`,
  an ungated `:hover`, a pressable without `:active` (add it to `PRESSABLE`), a
  pressed tone that eases in, an animated palette, a popover whose exit is not
  shorter than its entry, or a route transition that holds input fails the
  test.

The landing page has its own, separate motion (see
[Landing page](#landing-page)).

## Accessibility

- One `h1` per page, which takes focus after navigation; no skipped heading
  levels; a skip link to it.
- Everything works from the keyboard, with a visible focus ring
  (`--color-focus`, 2px).
- Never colour alone (principle 2). Every drawing has a key and a table or list
  that says the same thing.
- On touch and below 768px, buttons, inputs, selects, tabs, menu and palette
  items and copy buttons are at least 44px; standalone links at least 40px.
  Links inside sentences are inline.
- No page scrolls sideways at 390px. A wide table scrolls inside its own
  wrapper with the first column held.
- Print is always light and drops the frame, buttons and filters; every printed
  page opens with the organisation, the product and when it was printed.
- Not verified: screen readers, Firefox and Safari. See
  [verification.md](verification.md) for what was checked and how.

## Console security rules

The console server sends
`Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; …`
(see [console-api.md](architecture/console-api.md)). The UI is written for it:

- All markup is built by `assets/js/lib/dom.js`. Children become Text nodes,
  attributes come from an allowlist, `href` accepts only `#/…` routes, one
  same-origin server path (`/api/v1/auth/oidc/login`, the single sign-on
  start), a fixed set of project links and the project's `docs/*.md` pages;
  class names are validated tokens, and only form-state properties can be set.
  `innerHTML` and friends are never used.
- Route parameters and filters are validated against the contract's closed
  vocabularies before they reach a request, a class name or a link
  (`lib/route.js`).
- Outside text is shown in the evidence label (principle 1) and never becomes
  markup, SVG text, a file name or a URL the console follows.
- The CSRF token lives only in the API client's closure; the session is an
  HttpOnly cookie. Nothing sensitive goes into browser storage; an API key's
  token exists only in the create response, one Text node of the reveal panel
  and that function's closure.
- What the browser does keep: preferences (`aegismesh.theme`,
  `aegismesh.density`, `aegismesh.prefs`), which caveats were folded
  (`aegismesh.caveats`), the tour and the critical-notice switch
  (`aegismesh.tour`, `aegismesh.notify-toast`), how the case list
  opens and which cases each account saw, by account id and case id (`aegismesh.investigations-view`,
  `aegismesh.cases-seen`), dismissed banner and loss notices for this tab only
  (`aegismesh.banner-seen`, `aegismesh.loss-seen`, in `sessionStorage`), and per
  tenant saved event views (`aegismesh.views.<tenant>`) and up to six palette
  recents (`aegismesh.recent.<tenant>`).
  Saved views keep only non-evidence filters (node, class, sensor, kind, rule,
  severity, since, until): source keys and search text are
  attacker-influenced and never written. Recents name screens, actions, rules,
  sensors, cases and Guide entries, never sources or events. All of it
  is read back as untrusted input: parsed defensively, names stripped of
  control and bidi characters and capped, filters re-validated by
  `normalizeEventFilters` before they reach a URL or a request.
- A tenant switch replaces the token with the rotated one from the response. A
  401 for a request already in flight with the old cookie is treated as an
  answer, not as a sign-out.
- The live stream is filtered by the server only by origin (`node`), so every
  other filter is re-applied in the browser with the server's semantics
  (`matchesEventFilters`). When the stream drops, the UI calls
  `GET /api/v1/session` to tell an expired session from an outage, and
  reconnects with jittered exponential backoff from 1s to 30s.

`internal/consoleui/embed_test.go` fails the Go build if any shipped file needs
inline script or style, an inline event handler, another origin, a
non-relative import, a font that was not reviewed, or a markup or code sink
(`innerHTML`, `eval`, `new Function`, string timers and others). Dynamic
`import()` is allowed in one form, a string-literal relative `.js` specifier,
used to load screens on first visit; the test checks that each one resolves.
CSSOM writes (`el.style.transform = …`, `el.style.setProperty`) are allowed by
`style-src 'self'` and used for computed geometry only; `cssText` is forbidden.

The read cache (`lib/swr.js`) holds only responses the console server already
returned, in memory, for the life of the page: in-flight requests are shared, a
response under 10s old is reused, back and forward show one under 2 minutes old
and refresh it, and any write or tenant switch clears it. A response to a
request that started before the clear is never cached, so an answer from the
departing tenant cannot reappear. The audit trail is never cached or
prefetched, because reading it is an audited action.

## Brand

The name stays **AegisMesh**. The mark is a **net closed around a lure**: a
diamond perimeter, four links reaching in from its sides, and a solid diamond
at the centre that they do not touch.

- **Geometry:** 24-unit grid, three paths (`BRAND_PATHS` in `ui/icons.js`):
  perimeter `M12 2.75 21.25 12 12 21.25 2.75 12z`, links, lure. Stroke 1.75
  with round caps and joins (2 in the favicon), lure filled.
- **Colour:** one only. Drake `#0a6249` on light, light drake `#6fd3ae` on
  dark, white on a drake fill; the one-colour files use `currentColor`.
- **Wordmark:** "AegisMesh" in B612 Bold. In the SVG lockups it is drawn as
  outlines, so it looks the same where the font is not installed; its ink is
  `--color-ink` of the ground.
- **Files:** `site/assets/brand/aegismesh-mark{,-dark,-mono}.svg` and
  `aegismesh-lockup{,-dark,-mono}.svg`; the favicons
  `internal/consoleui/static/assets/icon.svg` and `site/assets/icon.svg` switch
  with the colour scheme. `webtest/brand.test.mjs` checks the shapes and
  colours of every copy.
- **Clear space:** half the mark's height on every side. **Minimum:** 16px for
  the mark, 96px wide for the lockup.
- **Don't:** rotate it, outline the lure, join the links to the lure, add a
  shield or a lock, put it in a container shape, stretch it, or use two
  colours or a gradient.

## Landing page

The page is generated. Edit the words in `scripts/landing-page/page.html`, then run
`node scripts/landing-page/build.mjs`; never edit `site/index.html` by hand. The drawings
come from `scripts/landing-page/visits.json`, real visits from `demo --console --seed small`,
laid out by the console's own `lib/track.js`. If the seed or that layout changes, rebuild the
page: `site.test.mjs` fails until the page matches. The notes at the top of the script say how
to take the visits again with `--refresh`.

`site/index.html` is static, not hosted and not embedded in the binary. It
follows **one synthetic visit** from the seeded demo
(`aegismesh demo --console --seed small`): the track across the decoys, what
it sent and got back, the stored event, the reading, the other sources that
took the same route, the week it sits in, what the product never does, the
commands to open the same visit, and the limits.

- It loads the console's `tokens.css`, `base.css` and typeface, then
  `site/assets/landing/landing.css`. No script, no inline style, nothing from
  another host, and it follows the system theme.
- Drawings are inline SVG with the console's [grammar](#grammar), hidden from
  assistive technology; every step of the drawn visit is also a list item.
- The evidence colours belong to one class, `.ev`; all colours are tokens.
- Images have width, height and a descriptive `alt`, and load lazily below the
  fold. Every file in `site/assets/landing/` is used by the page.
- Motion: the visit draws itself once on the first screen, only when reduced
  motion is not requested; hover only for fine pointers; buttons have press
  feedback.
- Where every drawing and capture comes from is in
  [`site/CREDITS.md`](../site/CREDITS.md). If the demo's seeded history
  changes, the drawings and the numbers beside them must be taken again.

`webtest/site.test.mjs` checks these rules.

## Running the mock

```bash
make ui-dev   # mock API and console on http://127.0.0.1:9121
node internal/consoleui/devserver/mock-server.mjs --port 9131 --scale large
```

Development tokens: `dev-viewer`, `dev-analyst`, `dev-admin`. The mock binds
loopback only, serves the console with the production security headers, and
answers from deterministic synthetic data: documentation-range addresses and
deliberately hostile evidence (markup, right-to-left override, very long
values, IPv6, keys containing `/`). Browser cookies are shared between ports,
so sign in again after switching mocks. It also serves `site/` read-only under
`/__site/`.

| Flag | Values (default first) | Effect |
|---|---|---|
| `--port` | 9121 | Listening port (also `PORT`) |
| `--scale` | `normal`, `large` | `large`: about 50,000 events over 7 days, 640 sources, 47 sensors, 36 playbooks, 6,000 audit records |
| `--worst` | `off`, `on` | Every display string becomes a worst case (long names, unbroken paths, bidi, emoji, one letter) |
| `--loss` | `none`, `disk`, `past`, `important`, `old` | What `/node` says about lost evidence: nothing, disk low now, ordinary events lost earlier, important ones too, or an older server's total only |
| `--fleet` | `hub`, `agent`, `both`, `none` | The mock node's fleet roles |
| `--accept-evidence` | `on`, `off` | Whether the hub accepts forwarded evidence |
| `--auth` | `token`, `oidc`, `both` | Sign-in methods; `oidc` uses a fake provider at `/__mock/idp` |
| `--tenants a,b` | `default` | Declared tenants; the first owns the local node |
| `--burst N` | off | Push N events 3s after each stream connects (or `GET /__mock/burst?n=200`) |
| `--round4` | `on`, `off` | `off`: no campaigns, actor profiles or posture |
| `--round5` | `on`, `off` | `off`: no accounts or settings (also turns off `--round6` and `--round8`) |
| `--round6` | `on`, `off` | `off`: no permissions, roles, editable settings or accepted risk |
| `--settings-editing` | `on`, `off` | Whether console settings can be edited |
| `--posture-acceptable` | `on`, `off` | `off`: posture checks without the `acceptable` fields |
| `--round8` | `on`, `off` | `off`: no notifications, assignees or cases from campaigns and sessions; `GET /__mock/notify?kind=…&severity=…` raises one when on |
| `--round11` | `on`, `off` | `off`: no visit groups, window coverage, server-side filters and order, kept evidence, archive or delete |
| `--round12` | `on`, `off` | `off`: no memory of visitors, export plans, deletion check, next steps or marks for open cases |
| `--round13` | `on`, `off` | `off`: no parts of a visit, contained campaigns, second kind of filtered export, severities of signals or counts apart in cases; a revoked key answers 204 |
| `--memory` | `on`, `unsaved`, `off`, `short` | The state of that memory. `unsaved`: not kept on disk; `short`: it reaches back 60 hours only |
| `--readable` | full, `short` | `short`: the console's memory starts inside the window, so figures are partial and say from when |
| `--fail-prefs` | off | Preference saves fail, to see the rollback |

The `--round*` flags make the mock answer like an older server.

## Testing

```bash
make ui-test                     # node --test, Node.js 20 or newer, no npm install
go test ./internal/consoleui/... # embed safety, fonts, literal imports
make lint test                   # required before a commit (AGENTS.md)
```

Tests worth knowing when changing the UI: `style` (the visual rules),
`contrast`, `motion`, `site` (shared files and the site pages), `brand`,
`preload` (`index.html` preloads exactly the first screen's modules; screens
load on first visit), `track`, `visit`, `fieldscreens` (includes
`assertEvidence()`, which fails when received text is outside an evidence
label), `loss`, `truth` (numbers that must agree between screens, what they
cover, and decisions that cannot be undone), `memory` (what may be said about
an earlier visit), `trust` (what a figure covers, exports before the click,
refusals), `parts` (mixed visits, two files from one filter, counts apart,
revoking a key), `mocktruth`, `mockmemory`, `mocktrust` and `mockparts` (the mock's
endpoints agree with each other and answer like the server). Each screen render is a User Timing measure
`screen:<route>`.

When you change `tokens.css`, `base.css` or `components.css`, copy it to
`site/assets/css/` and update `site/design-system.html`. Then look at the
screen at 1440, 1024, 768 and 390px, in both themes, with `--worst on`.
