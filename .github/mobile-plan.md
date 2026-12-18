# Mobile layout plan

Goal: the five pages in `app/static/` read well on a phone (~360–430px wide) without changing what they show on a desktop.

## What is wrong today

Checked by rendering each page at 390×844 (empty-data shells) and reading the CSS and chart code.

| # | Problem | Where | Effect on a phone |
| --- | --- | --- | --- |
| 1 | Header is a flex **row**: title on the left, nav pills on the right | `dashboard`, `epss`, `risk-index`, `cve` (`header`, `.nav`) | Title squeezed to ~half the width; the subtitle wraps every 2–3 words; pills stack into a ragged column on the right |
| 2 | Dashboard `.nav` has no `flex-wrap` | `dashboard.html:45` | The page is **496px wide**: it scrolls sideways (the GitHub icon and the Dark button sit off-screen) |
| 3 | "Powered by" badge is `position: fixed` bottom-right | `dashboard.html:167` | Sits on top of the filters and the card feed |
| 4 | Charts take their width once, at load, and keep a fixed height | `cve.html:252,278`, `epss.html:284`, `risk-index.html:568` | At ~330px of plot the axis labels collide, the end-of-line labels ("split: new EPSS model", last value) run off the right; rotating the phone does not redraw |
| 5 | Chart tooltips follow `pointermove` and are `white-space: nowrap` | `cve.html:416`, `epss.html:374`, `risk-index.html:681` | A tap shows one point; a tooltip near the right edge spills off-screen |
| 6 | Wide tables | `risk-index` components (7 columns, `nowrap` from column 3), `epss` movers | Readable only by sideways scrolling inside the panel; CVE and vendor columns scroll away from the numbers |
| 7 | Tile grids drop to 2 columns but keep desktop type | `.tiles` in `epss`, `risk-index`, `dashboard` (`.value` 1.9rem) | Big numbers and labels in ~170px tiles; long labels wrap to 3–4 lines |
| 8 | Two-column definition lists | `dl.glossary` (`risk-index.html:124`, `minmax(140px, …)`), `cve.html:61` | Definitions get ~200px; terms and text both wrap hard |
| 9 | Small tap targets | `.pill` (`padding: 4px 10px`, ~28px tall), `.act`, follow-up buttons, range buttons | Below the ~44px touch size; easy to mis-tap in the packed nav |
| 10 | Hover-only extras | `index.html:990` CVE hover card (300px wide), dashboard `.card:hover` un-fossilizing | On touch they fire on tap or not at all |
| 11 | Fixed composer dock | `index.html` `#dock`, `main` bottom padding 160px | With the keyboard open it can cover the last answer; no `safe-area-inset` for the iPhone home bar |

`index.html` is the one page already partly fixed: it switches the header to a column below 640px (`index.html:62-63`). That rule is the model for the others.

## Approach

CSS first, one breakpoint, then the few JS changes the charts need. No framework, no build step.

**One breakpoint: `max-width: 640px`** (the one `index.html` already uses), plus `@media (pointer: coarse)` for tap sizes. The existing 760px and 900px rules stay as they are for tablets.

**Shared CSS: decide this first.** The header, nav, pill, panel, tile, badge and tooltip rules are copied into all five pages (five copies, so past the "more than 3 times" rule). Two options:

- **A. Keep it per page.** Paste the same mobile block into each `<style>`. Smallest change, no route work, five places to keep in sync.
- **B. Extract `app/static/common.css`.** Move the shared rules (theme variables, header/nav/pill, panel, tile, badge, tooltip, the mobile block) into one file. Needs a way to serve it: there is no static mount today, each page is a `FileResponse` in `app/main.py`. Add `app.mount("/static", StaticFiles(directory=STATIC))` and a `<link rel="stylesheet" href="/static/common.css">` in each page.

Recommendation: B, done as its own step before the mobile work, so the mobile rules are written once. It is a refactor with no visual change, which makes it easy to check.

## Steps

Each step is small enough to review and commit on its own.

### 1. Header and nav (problems 1, 2)

On ≤640px, for every page:

```css
@media (max-width: 640px) {
  header { flex-direction: column; gap: 8px; }
  .nav { justify-content: flex-start; flex-wrap: wrap; }
  main { padding-top: 16px; }
  h1 { font-size: 1.2rem; }
}
```

and give the dashboard `.nav` `flex-wrap: wrap` at every width. Optional: let the nav scroll sideways in one row (`flex-wrap: nowrap; overflow-x: auto`) if a two-row nav still feels busy.

Check: no page wider than the viewport (`document.documentElement.scrollWidth === clientWidth`).

### 2. Fixed and floating bits (problems 3, 11)

- Dashboard "Powered by": on ≤640px make it `position: static`, centred at the end of `main`.
- `index.html` dock: add `padding-bottom: env(safe-area-inset-bottom)` (and `viewport-fit=cover` in the meta tag); size against `100dvh` rather than `100vh` where it is used.

### 3. Tiles, lists, panels (problems 7, 8)

On ≤640px:

- `.tile .value` down to ~1.4rem, `.panel` padding down to 12px.
- `epss` tiles stay 2 columns; `risk-index` tiles and `.sectors` stay 2 columns; dashboard `.tiles` inside `.top` stays 2.
- `dl.glossary` and the `cve` `dl` become one column (`grid-template-columns: 1fr`, `dt` bold, small gap before each `dt`).
- `index.html` `.bars`: let `.lbl` wrap (drop `nowrap`) or move the label above its bar.

### 4. Tables (problem 6)

Pick per table, smallest first:

- **Hide low-value columns** on ≤640px: risk-index components drop "Vendor / product" and "Joined"; epss movers keep CVE, now, change. Done with a class on those `th`/`td` (e.g. `.wide-only { display: none }` in the mobile block).
- **Pin the first column** (`position: sticky; left: 0`) on the tables that still scroll, so the CVE ID stays visible.
- Card rows (each row a small block) only if the two above are not enough; it is more JS.

The `index.html` answer tables already sit in `.table-wrap` with `overflow-x: auto`; pinning the first column helps there too.

### 5. Charts (problems 4, 5) — the JS part

In each of `cve.html`, `epss.html`, `risk-index.html`:

1. **Redraw on resize.** One debounced `ResizeObserver` on the chart element that calls the existing draw function. Fixes rotation and desktop window resizing too.
2. **Height follows width on narrow screens**, e.g. `const h = Math.min(HEIGHT, Math.max(200, width * 0.7))`.
3. **Fewer ticks when narrow.** Cap x-axis date ticks by width (about one per 80px) and y ticks at 3–4.
4. **Use the compact look under ~480px.** `risk-index` already has `f.compact` (smaller margins, no end labels, no "halt"/"split" text); pass it when the chart is narrow, and do the same trimming in `epss` and `cve` (move the end-of-line label into the legend or the tooltip).
5. **Touch tooltips.** Add `touch-action: pan-y` on the hit area so a horizontal drag scrubs the chart while vertical swipes still scroll the page; clamp the tooltip's left so it stays inside the chart box; allow it to wrap (`white-space: normal; max-width: 220px`).

The three charts share most of this code; if B was chosen above, this is a candidate for a shared `chart.js`, but only after all three are working, not before.

### 6. Touch (problems 9, 10)

```css
@media (pointer: coarse) {
  .pill, .act, .followups button, .range button { min-height: 40px; padding: 8px 12px; }
}
```

- `index.html` CVE card: on touch, open it on tap of the CVE link and close on a tap outside, instead of following the link straight away; keep it inside the viewport (its left is already clamped, also clamp the width to `min(300px, 100vw - 16px)`).
- Dashboard fossil cards: drop the hover un-tilt under `(hover: none)`, or un-tilt on tap.

## How to check each step

- Chrome/Firefox dev tools device mode at 360, 390 and 430 wide, portrait and landscape, light and dark.
- With real data: run the stack locally or under Compose (see `docs/developer-setup.md`) and open each page on a phone on the same network.
- One quick automated check that is worth keeping: a Playwright script that loads each page at 390px and fails if `scrollWidth > clientWidth`. This catches problem 2 coming back. It can live outside `tests/` (it does not need the database if it only checks the shells), or inside `tests/` with the full stack.

## Order and size

| Step | Files | Size |
| --- | --- | --- |
| 0 (optional, B) | `common.css`, `main.py`, 5 pages | medium, no visual change |
| 1 Header/nav | 4 pages (or `common.css`) | small; biggest visible win |
| 2 Fixed bits | `dashboard.html`, `index.html` | small |
| 3 Tiles/lists | 4 pages | small |
| 4 Tables | `risk-index.html`, `epss.html` | small–medium |
| 5 Charts | `cve`, `epss`, `risk-index` | medium (JS) |
| 6 Touch | all pages | small |

Steps 1–3 fix most of the "crammed" feeling and are CSS only.
