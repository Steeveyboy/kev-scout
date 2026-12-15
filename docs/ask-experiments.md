# Ask page experiments

An experimental version of the Ask page, built to see how far the chatbot can go with changes to the REST layer and the frontend only: no changes to the agent loop, the system prompt, the tools, ingest or the schema. Everything that would need one of those is listed under [Missing pieces](#missing-pieces).

> **Status:** after review, the lab page replaced the original Ask page. It is now `/` (file `app/static/index.html`); `/ask/lab` redirects there, and the original page was removed. The sections below record the experiments as they were run, so they still say `/ask/lab`.

- **The page:** <http://localhost:8000/> (file `app/static/index.html`).
- **Ask a question straight from the URL:** `/?q=What should I patch first among Fortinet KEVs?`.
- **New read-only endpoints** (queries in `app/ask_api.py`, routes in `app/main.py`):
  - `GET /api/ask/meta`: data freshness, headline numbers, chat model name, EPSS model changes, starter questions.
  - `GET /api/ask/cves?ids=CVE-…,CVE-…`: facts per CVE (1 to 25 IDs) plus an EPSS sparkline (at most 61 points). IDs the data does not know come back with `found: false`.
- **Tests:** `tests/test_api.py`, the `test_ask_*` functions. Expected values come from plain SQL on `kev` and `epss`.

Screenshots are in [docs/ask-experiments/](ask-experiments/). They were taken headless against `kev_night` with `qwen3.5-9b`.

| | |
| --- | --- |
| ![original](ask-experiments/00-classic-light.png) The original page | ![start](ask-experiments/01-start-light.png) Lab: start screen |
| ![start dark](ask-experiments/02-start-dark.png) Start screen, dark | ![docked](ask-experiments/10-docked-light.png) A thread, with the question box docked |
| ![prioritize](ask-experiments/03-prioritize-light.png) A ranking answer | ![prioritize dark](ask-experiments/04-prioritize-dark.png) The same answer, dark |
| ![work](ask-experiments/05-show-your-work-dark.png) Show your work, expanded | ![hover](ask-experiments/06-hover-card-light.png) CVE hover card |
| ![filter](ask-experiments/07-filter-light.png) A list answer | ![check](ask-experiments/08-check-planted-dark.png) The check on a planted bad answer |
| ![mobile](ask-experiments/09-mobile-dark.png) Phone width, dark | |

## Brainstorm

Every idea I wrote down before building, grouped. ✔ means built and kept, ✘ means tried and dropped, ○ means not built (in scope but not done tonight), ▲ means it needs something out of scope (see Missing pieces).

**Trust: show where the answer came from**
- ✔ "Show your work" timeline (#17): every tool call with its arguments as chips, a one-line digest, how long it took, and the full result card.
- ✔ A waterfall bar showing where the time went: model or tools.
- ✔ A check on the answer (a client-side preview of #21): every CVE in the answer is looked up. Did a tool return it, is it only in the database, or is it unknown? Every probability next to a CVE is compared with its EPSS score.
- ✔ Data-as-of badge (#15), with KEV, EPSS, history span, search index size and model name in its tooltip.
- ✔ A "same model reply" marker when the model asks for several tools at once.
- ▲ Exact model time and token counts per step (the agent sends no event when the model starts or finishes).
- ▲ A server-side check that can correct the answer, not just flag it (#21).

**Understanding the answer**
- ✔ CVE chips: every CVE ID becomes a chip with a status dot (the check result).
- ✔ Hover cards on every chip: KEV name, vendor and product, EPSS with percentile, a sparkline of EPSS over the loaded history, KEV dates, "Open CVE page", "Ask about it".
- ✔ A "Patch order" chart when `prioritize` ran: EPSS bars in rank order, red for ransomware, overdue flags.
- ✔ An "Added to KEV, by month" histogram when `filter_kev` ran.
- ✔ A "Cited CVEs" card grid: KEV and ransomware badges, EPSS, sparkline.
- ✔ Dashed lines on sparklines where the EPSS model changed, so the 2026-06-15 jump does not read as real change.
- ✔ A result card for `prioritize`, which the original page shows only as raw JSON.
- ✔ Nested sub-bullets in the markdown renderer, because the models use them a lot ("Ransomware: Yes" under each CVE).
- ▲ "What to do" from the KEV `required_action` in the answer itself (needs `get_cve`, #3).
- ▲ Marking the 2026-11-25..30 EPSS feed dip on sparklines (needs a list of known bad days).

**Getting started**
- ✔ Starter cards built from today's data: "patch first" for the vendor with the most KEV additions in the last 90 days, and EPSS for the riskiest KEV addition in the last 30 days.
- ✔ Headline numbers under the starters.
- ✔ Recent questions (kept in this browser).
- ○ Vendor and product autocomplete in the question box. A read-only endpoint over `kev` would do it; not built.
- ▲ "My stack" chips that keep every question scoped to your vendors (#4).

**Doing something with the answer**
- ✔ Copy as Markdown, download a Markdown report (question, answer, tool calls, timings, data dates, raw results), copy a link that asks again.
- ✔ CSV of the rows behind the patch-order chart or the histogram: a patch list to hand on.
- ✔ Follow-up suggestions, built from templates over this turn's tool arguments and results.
- ✘ Thumbs up and down, saved in this browser only. Removed after review (experiment 12).
- ✔ Print styles: the thread only, every step expanded.
- ▲ Feedback that reaches the evals (needs storage).
- ▲ Follow-ups that use the conversation ("and for Citrix?") (needs multi-turn).

**Flow and polish**
- ✔ A redesign: hero start screen, then a thread with the question box docked at the bottom. Both themes, phone width.
- ✔ Keyboard: `/` focus, `Enter` ask, `Shift+Enter` new line, `↑` last question, `Esc` stop, `Ctrl+K` new conversation. A `?` key for the shortcut sheet was removed after review (experiment 12).
- ✔ Stop button: the send button turns into a stop button while a question runs.
- ✔ A live elapsed timer and the current step in the header while a question runs.
- ✘ A typewriter effect on the answer.
- ✘ A right-hand evidence rail.
- ✘ Saving whole conversations in localStorage.

## Experiments

Each one says what I tried, why, what you see, whether it stayed, and how to see it. Unless noted otherwise, "ask" means type the question at `/ask/lab`, or open `/ask/lab?q=<question>`.

### 1. Redesign: start screen, thread, docked question box (kept)

- **What and why.** The original is a single form with one answer underneath. Asking again replaces the answer. The lab opens on a start screen (headline, question box, four starter cards, headline numbers, recent questions). After the first question it becomes a thread: each question keeps its own work panel and answer, and the question box docks at the bottom.
- **Visual.** The first version had a landing-page look: a big headline, a radial glow behind it, a blurred sticky top bar, shadows, and an accent-wash background on chips. It was replaced after review; see experiment 12 for the current look.
- **Honesty note.** Under the docked box the page says "Each question is answered on its own; earlier turns are not sent to the model." The agent takes one question at a time, so a thread could suggest a memory it does not have.
- **See it.** `/ask/lab` (screenshots 01, 02, 10), then ask anything.

### 2. Data-as-of badge (kept)

- **What and why.** The badge in the top bar reads "Data as of Dec 4, 2026 · qwen3.5-9b". It turns amber when the newest KEV addition is more than 7 days old. The tooltip gives KEV count and date, EPSS count, date and model version, the EPSS history span, the search index size and the chat model. This is the UI half of #15. The `flags_stale_data` grader checks the same thing in answers.
- **Data.** `/api/ask/meta`.
- **See it.** Hover the badge.

### 3. Show your work timeline (kept, iterated)

- **What and why.** #17. A collapsible panel above each answer. It is open while the question runs and folds to one line when it finishes: "Show your work · 7.0s · 1 tool call · tools 12 ms, model 6.8s".
  - **Steps.** Inside are numbered steps: model steps ("Model reads the question and picks a tool"), and tool steps with an icon per tool, the arguments as `key=value` chips, the digest ("32 matches, top 10 ranked"), the time, and an expandable result card (raw JSON under that).
  - **Waterfall.** A thin bar splits the total time into model (grey) and tools (accent). While the question runs, the remaining part is striped.
- **What it showed.** On this setup almost all the time is the model: tools take 1 to 200 ms (`search_docs` is the slow one, because it embeds the query), and the model 4 to 8 seconds. That is worth knowing for #11.
- **Iteration 1.** "model 100% of the time" read oddly, so the header now gives both times. Times under a second show in ms.
- **Iteration 2.** When the model asks for two tools in one reply (for example "compare the EPSS of A and B"), the two `tool_call` events arrive back to back. The first version showed a fake 1 ms "model decides what next" step between them. Now a gap under 50 ms counts as the same reply, and the second tool shows "same model reply".
- **Limits.** Model time is inferred from the gaps between events, because the agent emits nothing when a model call starts or ends (see Missing pieces).
- **See it.** Ask "Compare the EPSS scores of CVE-2021-44228 and CVE-2023-0028" and expand the panel (screenshot 05). While it runs you see the live view.

### 4. CVE chips and hover cards (kept)

- **What and why.** Every CVE ID in an answer, a result card or a chart becomes a chip. Hovering or focusing one opens a card with:
  - the KEV name, vendor and product;
  - EPSS with "top x% of CVEs";
  - a sparkline of EPSS over the loaded history;
  - the KEV added and due dates;
  - "Open CVE page →" and "Ask about it".
  
  You learn what a CVE is without leaving the answer.
- **Data.** `/api/ask/cves`, one batch request per answer for every cited CVE (about 140 ms for 5 CVEs), cached in the page. A chip in a tool result that was not cited fetches its card on first hover.
- **Sparkline choices.** The y-axis is a fixed 0 to 100% scale, as on `/cve/<id>`, so a flat line near the top really means "always near 100%". The x-axis is real time, because history is weekly before September (thinned) and daily after. A dashed line marks EPSS model changes (2026-06-15): every score moves that day.
- **See it.** Ask "Which Ivanti KEVs are used in ransomware campaigns?" and hover a CVE (screenshot 06).

### 5. The answer check (kept): a client-side preview of #21

- **What and why.** After the answer arrives, the page checks it against the data in code, not with a model (the approach #21 recommends):
  - **CVE status.** Each cited CVE is **green** if a tool returned it for this question, **amber** if it exists in KEV or EPSS but no tool returned it (the model named it from memory), **red** if neither KEV nor EPSS knows it (probably made up). The chip's dot shows the status.
  - **Numbers.** Each probability-looking number (`0.98446`, `56.0%`) on a line that names exactly one CVE is compared with that CVE's EPSS score and percentile. So is one on an "EPSS: …" sub-bullet under a CVE line. More than half a percentage point off from both, and it gets a wavy red underline, with the true value in its tooltip.
  - **Summary.** A "Check" section sums it up: "5 from tool results · 5 numbers match the data".
- **How the pairing works.** The same rule #21 proposes: a number belongs to the CVE on the same line, or to the last CVE above it if the line is about EPSS. A line naming two CVEs is skipped, not guessed. Percentiles ("99.994th percentile", "percentile 0.99") are recognised so they don't count as wrong EPSS scores.
- **What it showed.** In every live answer tonight (Fortinet, Ivanti, Microsoft, Mitel, a CVE comparison), all CVEs were green and all numbers matched. With `qwen3.5-9b` and these questions the model stayed grounded. The check only shows its value on a bad answer. Screenshot 08 shows it on a planted one: a correct score, a wrong score (12.5% for a CVE at 99.9%), and a CVE that does not exist. It caught all three.
- **Limits.** It can flag but not fix: a correction needs the agent (Missing pieces #1). It checks only CVEs and probabilities, not dates, counts or vendor names.
- **See it.** Any answer that cites CVEs. To see it catch errors without waiting for a bad answer, open `/ask/lab`, then paste this into the browser console. It feeds the page a planted answer, using the page's own functions:

  ```js
  (async () => {
    showThread();
    const t = newTurn("Planted answer: is the check catching errors?");
    closeModelStep(t, "model");
    t.calls.push(addToolStep(t, "epss_score", { cve_id: "CVE-2021-44228" }));
    onEvent(t, { event: "tool_result", data: { tool: "epss_score", result: { cve_id: "CVE-2021-44228", found: true, epss: 0.99999, percentile: 1, score_date: "2026-12-04", in_kev: true } } });
    onEvent(t, { event: "done", data: { answer:
      "**CVE-2021-44228** has an EPSS score of 0.99999.\n\n- CVE-2018-13379 has an EPSS of 12.5%\n- CVE-2099-00001 is also critical\n" } });
  })()
  ```

### 6. At-a-glance charts (kept, iterated)

- **Patch order** (when `prioritize` ran). One row per ranked CVE: rank, chip, product, an EPSS bar (red if used in ransomware), EPSS % and "overdue". The rule (`ranked_by`) is printed in the header. This chart is the "what do I patch first" answer at a glance, straight from the tool result. The prose answer usually lists only the top 5 of the 10.
- **Added to KEV, by month** (when `filter_kev` ran with 3 or more rows). A histogram of the returned rows by month, with "N of M matches · K used in ransomware".
  - **Iteration.** The first version stretched 4 bars across the full width and labelled only the ends. Bars are now capped in width and centred, with counts on top. Every month gets a label when there are 12 or fewer.
- **CSV button** on both: the rows the tool returned, as a file.
- **Dropped variant.** Drawing these from numbers in the answer text instead of the tool result. That would chart whatever the model wrote, including mistakes.
- **See it.** Ask "What should I patch first among Fortinet KEVs?" (screenshots 03, 04) and "Which Microsoft KEVs were added since 2026-09-01?" (screenshot 07).

### 7. Cited CVE cards (kept)

- **What and why.** One card per cited CVE (6 shown, "Show N more" for the rest): chip, KEV and ransomware badges, vendor and product, EPSS, sparkline. An unknown CVE gets a red "unknown" card: "Not in KEV or EPSS. Possibly made up."
- **See it.** Any answer that cites CVEs.

### 8. Actions and follow-ups (kept)

- **Actions.**
  - **Copy:** the answer as Markdown.
  - **Report:** a Markdown file with the question, the answer, each tool call with its arguments, digest and time, total time, data dates and model, and the raw tool results in a collapsed block. That makes it an audit trail you can attach to a ticket.
  - **Link:** a `/ask/lab?q=…` URL that asks the question again.
  - **Ask again.**
  - **On the right:** which tools ran and the data date.
- **Follow-ups.** Up to three, as buttons under the answer. They come from templates over this turn's tool arguments and results, not from a model, so they are instant and always name real vendors and CVEs:
  - another view of the same vendor ("…used in ransomware campaigns?", "…added in the last 90 days?");
  - the EPSS of the top cited CVE;
  - techniques for the top KEV's vulnerability name;
  - KEVs for the top ATT&CK result.
- **Thumbs up and down: removed.** The first version stored them in the browser only and showed a "Saved in this browser only" message, so the feature did nothing useful. They come back when feedback is stored on the server (Missing pieces #6).

### 9. Keyboard and stop (kept)

- **Keys.** `/` focus, `Enter` ask, `Shift+Enter` new line, `↑` (empty box) last question, `Esc` stop or close, `Ctrl/Cmd+K` new conversation. The tip under the box lists `Enter`, `Shift+Enter` and `Esc`; the "all shortcuts" link opens the full list.
- **Stop.** The Ask button becomes a Stop button while a question runs. Stopping aborts the fetch, and the turn shows "Stopped".
- **Tested** with real key presses in headless Chromium (results in experiment 12).
- **Limit.** The server still finishes the model call in progress (see Missing pieces).

### 10. Dropped experiments

- **Typewriter effect.** The agent sends the whole answer as one `token` event after the last model call. Animating it letter by letter would fake streaming and add delay to a page whose point is honesty about what happened. Dropped. Real streaming needs the agent (Missing pieces #2).
- **Right-hand evidence rail.** A sticky side panel with the cited CVEs of the selected turn. It needed "which turn is selected" state, and it did not fit a phone. The inline "Cited CVEs" section does the same job. Dropped.
- **Saving whole conversations in localStorage.** Tool results are large (`filter_kev` returns up to 200 rows), and a reloaded conversation would look like it has memory the agent lacks. Only the last 8 questions are kept. Dropped.

### 12. After review: house style, no thumbs, tested shortcuts

The user liked the features (small charts, CVE cards, visible work) but not the look: "looks vibe coded", and the background gradient gave it away.

- **Restyled to match `dashboard.html`, `epss.html` and `cve.html`.**
  - **Same as those pages:** CSS variables and palette (`--chart` included), 15px/1.5 system font, `h1` at 1.4rem with the accent dot, the `.pill` nav and theme toggle, panels with a 1px border and a 10px radius on a flat `--bg`.
  - **Removed:**
    - the radial glow and the big "What do I patch first?" headline;
    - the blurred sticky top bar;
    - every shadow except the small tooltip shadow `/cve/<id>` also uses;
    - the accent-wash backgrounds;
    - the pulsing status dot and hover lifts;
    - starter-card icons;
    - the area fill under sparklines;
    - the gradient behind the docked question box (now flat `--bg` with a top border).
  - **The question box** is the classic page's textarea plus an "Ask" button, which turns into "Stop" while a question runs.
  - **Only two colours are added:** `--ok` and `--warn`, because the check's three states need them.
  - **Layout and features are unchanged.** "New conversation" and "all shortcuts" moved from the nav into the hint line under the question box, so the nav matches the other pages (Classic Ask, Dashboard, EPSS trends, theme).
- **Thumbs up and down removed.** Saving them only in the browser, with a message saying so, read as a fake feature. They come back with server-side feedback (Missing pieces #6).
- **Shortcuts tested.**
  - **How.** A script drives headless Chromium over the DevTools protocol (`Input.dispatchKeyEvent`, real key events, not `dispatchEvent`) and asserts each effect. Playwright's own Chromium in `~/.cache/ms-playwright` would not start (missing `libnspr4.so`), so I used the snap Chromium.
  - **`?` removed.** It failed whenever the question box had focus, which is most of the time, including right after the page loads: the key just types a "?". It is gone, and so is its tip. The "all shortcuts" link opens the list.
  - **`Ctrl+K`** is tested in headless Chromium only. A desktop browser may keep it for its own search box.

  | Shortcut | Situation | Result |
  | --- | --- | --- |
  | `/` | focus outside the box | pass: box focused, no "/" typed |
  | `Enter` | text in the box | pass: question sent, box cleared, button shows Stop |
  | `Shift+Enter` | text in the box | pass: new line, nothing sent |
  | `Esc` | question running, focus in the box | pass: turn shows "Stopped", button back to Ask |
  | `Esc` | question running, focus outside the box | pass |
  | `Esc` | shortcut list open | pass: closes it |
  | `↑` | empty box | pass: last question restored |
  | `↑` | box has text | pass: text untouched |
  | `Ctrl+K` | thread with 2 turns | pass: thread cleared, start screen back, box focused |
  | `?` | focus in the box | fail before the fix: typed "?" instead of opening help. Removed. |
  | `?` | after removal, focus outside the box | pass: does nothing |

### 13. Promote to `/`? Not yet

The lab does everything the original does, and more. I did not promote it, for three reasons:

1. **It needs two new endpoints.** Without `/api/ask/*` it still works, but with no badge, no check and no cards.
2. **It is long.** About 1,280 lines in one file, against 500. The original is a good, small teaching example of the stream protocol.
3. **You should look first.** Several choices (the green/amber/red semantics, templated follow-ups) are product decisions.

To promote it, point `index()` in `app/main.py` at `ask-lab.html`, and keep the classic page at `/ask/classic`. The dashboard's "Ask kev-scout" links use `/?q=`, which the lab also reads.

## Finding: four questions at once exhaust the database pool

Taking four screenshots in parallel, one question failed with `PoolTimeout: couldn't get a connection after 10.00 sec`. The cause:

- `/ask/stream` holds a pooled connection for the whole question, including the 5 to 10 seconds the model thinks.
- The pool has `max_size=4`.
- The page's own `/api/ask/meta` and `/api/ask/cves` calls need a connection too.

So a fifth request in the same window waits, and fails after 10 seconds. This is the original page's behaviour too, not something the lab added. It matters as soon as more than one person uses kev-scout. See Missing pieces #3.

## Missing pieces

Ranked by impact. Each needs something outside the REST layer and frontend: the agent loop, a tool, the schema or ingest.

1. **Server-side answer check with a revision (#21).** The lab's check flags made-up CVEs and wrong scores, but it cannot fix them, and it runs only in this page. Done in `ask_events`, it would give:
   - one corrected rewrite of the answer;
   - a `check` stream event the page could show directly;
   - the same check for `/ask`, the evals and the index analyst (#22).
   
   The lab's pairing rules (same line, or an EPSS sub-bullet under the CVE; skip lines that name two CVEs; recognise percentiles) are a tested starting point. **Backlog: #21.**
2. **Real streaming and per-step model events.** Today the agent yields `tool_call`, `tool_result`, one `token` with the whole answer, and `done`. The user waits 4 to 8 seconds and then the answer appears at once. Model time in the waterfall is inferred from the gaps between events. Wanted:
   - `chat()` with `stream: true`, forwarding tokens as they come;
   - a `model` event per call with latency and the provider's `usage` (prompt and completion tokens).
   
   That enables a live answer, an exact waterfall, and per-answer token cost in the work panel and the report. **Backlog: new item "streaming answer and per-step model events" (UI, with #17; token counts also feed #11).**
3. **Release the database connection while the model thinks.** `/ask/stream` holds one of the 4 pooled connections for the whole question, so four simultaneous questions block everything else (seen tonight, see the finding above). Fixing it is an agent change: take a connection only around `run_tool` and `system_prompt`, not around the model calls. Raising the pool size is a stopgap and a deploy setting. **Backlog: new item under Deployment and ops, "don't hold a DB connection during model calls".**
4. **`get_cve` tool (#3).** The model never sees `required_action`, `notes` or the due date of a single CVE, so it cannot say what to do. The hover card can show `required_action`, but the answer cannot use it. The data is already in `dashboard.cve_detail`. **Backlog: #3.**
5. **Multi-turn conversations.** The page shows a thread, but each question goes to the agent alone. "And for Citrix?" or "rank those by EPSS" fail. Needed:
   - `ask_events` takes earlier turns (questions plus answers, perhaps the tool results, trimmed);
   - `/ask/stream` accepts them.
   
   Then follow-up chips could be real follow-ups. **Backlog: new item "multi-turn questions" (Agent and tools).**
6. **Feedback that reaches the evals.** The lab had thumbs up and down stored in the browser only; they were removed because that did nothing useful. Needed to bring them back:
   - an `answer_feedback` table (question, answer, tool calls, model, value, time), created with `IF NOT EXISTS`;
   - a `POST /api/feedback`.
   
   Bad answers would become candidate eval cases. **Backlog: new item under Evals, "feedback to eval cases" (relates to #11 and #12).**
7. **CVE to ATT&CK links (#5).** The follow-up "Which ATT&CK techniques relate to <vulnerability>?" is answered by vector search over technique text: a guess. With a KEV-to-ATT&CK mapping table, the hover card and the answer could list the actual techniques. **Backlog: #5.**
8. **EPSS trend tool (#6).** The sparklines show a CVE rising or falling, but the agent cannot answer "which Fortinet KEVs rose most this month?". It needs an `epss_trend` or movers tool over `app/epss_history.py`. **Backlog: #6.**
9. **Server-side cancellation.** Stop aborts the browser's request, but the agent finishes the model call in progress, and Starlette stops the generator only at its next yield. The agent could check for disconnection between steps, and the chat call could take a shorter timeout. **Backlog: new item, small; goes with #2.**
10. **Known data anomalies as data.** The 2026-11-25..30 EPSS feed dip shows as a sharp drop at the right end of almost every sparkline. A small `epss_anomalies` table (or a list in `ingest.py`) would let every chart shade those days, as #19's "known issue" asks. **Backlog: #19 (known issue).**
11. **Stack-aware questions (#4).** "My stack" chips in the question box (Fortinet, Citrix, Confluence) need the tools to accept several vendors. Today the model would have to make one call per vendor. **Backlog: #4.**
12. **Stored answers for share links.** "Link" re-asks the question, so the answer can differ, and the model is slow. A stored answer (an `answers` table keyed by an ID) would make links stable and citable. **Backlog: new item, low priority.**

## How to see it

```bash
make run PORT=8000                         # or: uv run --env-file .env uvicorn app.main:app --reload
# then open:
#   http://localhost:8000/                                              start screen
#   http://localhost:8000/?q=What%20should%20I%20patch%20first%20among%20Fortinet%20KEVs%3F
uv run --env-file .env pytest tests/test_api.py -k ask -q   # tests for the new endpoints and page
```

Questions that show each feature:

| Question | Shows |
| --- | --- |
| What should I patch first among Fortinet KEVs? | patch-order chart, CSV, cited cards, follow-ups |
| Which Microsoft KEVs were added since 2026-09-01? | month histogram, table answer with chips |
| Compare the EPSS scores of CVE-2021-44228 and CVE-2023-0028 | two tools in one model reply, result cards, a CVE not in KEV |
| Which ATT&CK techniques relate to dumping credentials? | `search_docs` (the slowest tool), technique links |
| Which Mitel KEVs are used in ransomware, and what is Log4Shell's CVE? | two different tools, check over 6 CVEs |
