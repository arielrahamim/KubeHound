# Fork notes — arielrahamim/KubeHound

Working notes for this fork of [DataDog/KubeHound](https://github.com/DataDog/KubeHound).
Everything below lives on `feat/report-command`, currently uncommitted in the
working tree (`git diff` / untracked files) sitting on top of upstream `main`
at `b5fcc0a`.

## What this fork adds, in general

Two independent feature threads:

1. **Configurable Kubernetes API health-check endpoint** (prior session).
   Managed control planes (GKE in particular) drop the legacy `/healthz` alias.
   `pkg/config/collector.go` gains `CollectorLiveHealthCheckEndpoint` /
   `DefaultK8sAPIHealthCheckEndpoint`, wired through `pkg/cmd/dump.go` as a
   `--healthcheck-endpoint` flag and `pkg/collector/k8s_api.go` as the probe
   target, defaulting to `/healthz` but overridable to `/livez` or `/readyz`.

2. **`kubehound report` — a self-contained attack-path HTML report** (this
   session + earlier report-package groundwork). New `pkg/report/` package,
   new `report` subcommand, and an auto-generated report at the end of
   `kubehound` live runs (`cmd/kubehound/root.go`).

```
DataDog/KubeHound (upstream)
        │
        ▼
arielrahamim/KubeHound (this fork)
        │
        └── feat/report-command
             ├── health-check endpoint config   (collector/config/dump.go)
             └── report command                 (pkg/report/, cmd/kubehound/report.go)
```

## `pkg/report` — architecture

Read-only: queries JanusGraph directly over its HTTP Gremlin endpoint (not the
WebSocket client the ingest path uses — no need for a persistent session for a
single report run), shapes the result into a JSON-serializable `Model`, and
renders that model into one dependency-free HTML file plus a JSON sibling.

```
                         kubehound report  /  kubehound (live, auto)
                                     │
                                     ▼
                         ┌───────────────────────┐
                         │   report.Generate()    │   pkg/report/report.go
                         └───────────┬───────────┘
                                     │
                    ┌────────────────┼────────────────┐
                    ▼                                  ▼
        ┌───────────────────────┐          ┌─────────────────────────┐
        │   gremlinClient        │          │   AttackCatalog          │
        │   client.go             │          │   catalog.go             │
        │   (HTTP Gremlin POST)   │          │   (curated attack refs,  │
        └───────────┬────────────┘          │    keyed by edge label)  │
                    │ GraphSON v3                          │
                    ▼                                       │
        ┌───────────────────────┐                          │
        │   decodeGSON()         │                          │
        │   graphson.go           │                          │
        │   (@type/@value unwrap) │                          │
        └───────────┬────────────┘                          │
                    ▼                                       │
        ┌───────────────────────┐                          │
        │   queries.go            │◄─────────────────────────┘
        │   entities / vectors /  │
        │   namespaces / choke    │
        │   points / chains       │
        └───────────┬────────────┘
                    ▼
        ┌───────────────────────┐
        │   Model{}               │   model.go — fully JSON-tagged
        └───────────┬────────────┘
                    │
          ┌──────────┴──────────┐
          ▼                      ▼
┌───────────────────┐  ┌─────────────────────┐
│ kubehound-report    │  │ kubehound-report      │
│      .html          │  │      .json            │
│ (template + CSS +   │  │ (json.MarshalIndent   │
│  JS + embedded       │  │  of the same Model —  │
│  Model JSON,         │  │  machine-readable      │
│  self-contained)     │  │  sibling)              │
└───────────────────┘  └─────────────────────┘
```

Files:

| File | Role |
|---|---|
| `report.go` | Entry point (`Generate`). Pings JanusGraph, builds the model, renders, writes both outputs. |
| `client.go` | Minimal HTTP Gremlin client — just enough to POST a query and get GraphSON back. |
| `graphson.go` | Recursively unwraps GraphSON v3 `{"@type","@value"}` envelopes into plain Go values. |
| `queries.go` | The actual Gremlin traversals: entity/technique/vector/namespace counts, choke points (`groupCount` over sampled critical paths), concrete attack chains. |
| `catalog.go` | Static, offline, curated attack reference (what/why/fix per edge label), asserted complete against `pkg/kubehound/graph/edge` by a test. |
| `model.go` | The full JSON payload shape (`Model`, `Chain`, `ChokePoint`, `AttackCard`, `Count`) plus the fixed categorical orderings for entity types and attack vectors. |
| `templates/report.html.tmpl` | The HTML shell — `html/template`, embeds CSS/JS/Model JSON inline. |
| `templates/report.css` | All styling — no external stylesheet. |
| `templates/report.js` | All client-side interactivity — no external script, no build step. |

## Report UI — this session's redesign

Started from a single scrolling "Dashboard" page with a wall-of-text attack
chains table (chains wrapped across 3–4 lines each, table grew without bound).
Ended at a fixed-viewport, 4-tab layout — `html,body{overflow:hidden}`, each
panel sized to fill exactly one screen, paginated data instead of endless
scroll:

```
┌──────────────────────────────────────────────────────────────────────┐
│ 🐗 KubeHound Report   cluster · timestamp    [Overview][Choke][Chains]│
│                                                        [Reference] ◐  │
│  451            2,688           114              7                   │
│  CRITICAL PATHS ENTITIES        CONTAINER ESCAPES NODES               │
├──────────────────────────────────────────────────────────────────────┤
│  Overview           │  Choke Points     │  Attack Chains  │ Reference │
│ ┌────────┬────────┐ │ ┌───────────────┐ │ ┌─────────────┐ │┌────────┐│
│ │ vectors│  ns    │ │ │ resource type │ │ │hops slider  │ ││carousel││
│ │ (bar   │ (bar   │ │ │ paths (paged, │ │ │vector chips │ ││ 1 / 24 ││
│ │ chart) │ chart) │ │ │  10/page)     │ │ │chain table  │ ││what/why││
│ │        │        │ │ │               │ │ │(paged, 8/pg)│ ││fix     ││
│ └────────┴────────┘ │ └───────────────┘ │ └─────────────┘ │└────────┘│
└──────────────────────────────────────────────────────────────────────┘
        one panel visible at a time — clicking a tab swaps the section,
        never the scrollbar
```

Changes, in order they happened:

1. **Chain rows collapsed to one line.** `chainflow` truncates with an
   ellipsis + a `title` tooltip carrying the full chain text, instead of
   wrapping across lines.
2. **Chains paginated** (8/page) with prev/next + page counter, mirroring the
   Attack Reference carousel that already existed. Page resets to 1 on any
   filter change (vector chip, hop slider, choke-point click, sort, "see
   chains").
3. **Fixed a real overlap bug**: dropped `overflow:hidden`/`ellipsis` on
   `.node-name` when trimming — text spilled past its 150px box into
   siblings. Restored.
4. **Whole-page scroll eliminated.** The user's actual ask (misread the first
   time as "just the chains table"): `html,body{overflow:hidden}`, flex
   column layout, one Dashboard split into 4 flat tabs (Overview / Choke
   Points / Attack Chains / Attack Reference), each sized to its own screen.
   Choke points gained the same pagination pattern (10/page). Clicking a
   choke row now jumps to the Attack Chains tab, filtered.
5. **Overview cards stretched to fill height** — `lists-row` wasn't flexed,
   left a dead gap under short lists.
6. **Full dataviz-audited redesign**, after loading the `dataviz` and
   `artifact-design` skills:
   - **Real bug caught**: chain-node names and the attack-reference vector
     pill colored *text* with the categorical hue directly — fails contrast
     in light mode and breaks "text wears text tokens, never the series
     color." Fixed: identity now carries via a small dot/chip; text stays
     neutral ink everywhere (chain nodes, choke `type-chip`, `vec-pill`).
   - **Palette re-validated** with the skill's `validate_palette.js` against
     both themes. A first attempt to fix contrast WARNs by recoloring
     PermissionSet/Identity *broke* CVD separation (ΔE 2.1, near-indistinguishable
     for protanopia) — reverted to the original hues, which already PASS
     CVD; the WARN is satisfied by the new dot+neutral-label pattern instead
     of chasing contrast on colors meant for identity, not text.
   - **Attack Vectors / Namespaces** became real horizontal bar charts (thin
     rounded track+fill, hover tooltip with count + % share) instead of
     plain number lists — magnitude reads as a bar, per the form heuristic.
   - **Type pairing**: `ui-monospace` for data (KPI numbers, table headers,
     tags, technique labels), sans-serif for prose/nav — ties to the tool's
     CLI/terminal heritage.
   - New `--accent` token (warm copper), distinct from the categorical data
     hues, drives interactive chrome only (active pager, slider, focus,
     "see chains" button) — semantic/identity color stays separate from UI
     accent.
   - Base font 14→15px, KPI numbers 24→32px, row heights/padding/gaps bumped
     throughout — the standing complaint was "small, not informative."
7. **JSON export.** `report.Generate()` now also writes
   `kubehound-report.json` next to the HTML (`jsonOutputPath()` swaps the
   extension) — `json.MarshalIndent` of the same `Model` embedded in the
   page's `window.__MODEL__`, for scripting/CI consumption without scraping
   HTML. Wired into both the `report` subcommand and the auto-generated
   report after a live run.

Every step was verified by extracting the real cluster's `window.__MODEL__`
JSON out of a previously-generated report and re-running `report.render()`
against it via a throwaway `_test.go` (removed after each check) — no live
JanusGraph needed to preview template/CSS/JS changes.
