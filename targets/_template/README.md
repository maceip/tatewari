# New Stress Target & Guest Author Guide (`stress-post.v1`)

To onboard a new target (kernel module, eBPF probe, runtime guard, LLM, agent sandbox, proxy, or hardware TEE) — whether authored internally or submitted via a **guest author PR**:

## Required Steps

1. **Add an author profile** (guest authors only):
   - Create `inreview/src/content/authors/<handle>.md` with `name`, `avatar`, `bio`, and optional `socials` (see `inreview/src/content/authors/ryan.md`).
2. **Create the target harness directory:**
   - Copy `stress-harness/targets/_template/` to `stress-harness/targets/<target>/`.
3. **Commit a real, runnable PoC / harness** (enforced by `HasCommittedPoc<S>`):
   - Place at least one real, non-empty executable harness/PoC script (`.py`, `.sh`, `.ts`, `.js`, `.go`, `.rs`, `.c`, `.java`, `Makefile`, or `Dockerfile`) under `stress-harness/targets/<target>/` (outside `results/`).
4. **Run against the real target & commit raw JSON results:**
   - Commit the verbatim machine-readable JSON outputs under `stress-harness/targets/<target>/results/`.
   - Create `stress-harness/targets/<target>/summary.json` matching [`summary.schema.json`](./summary.schema.json) (`schemaVersion: "stress-post.v1"`), including `targetMeta` and raw JSON `assertions`.
5. **Author the STRESS review article:**
   - Copy [`post-template.md`](./post-template.md) to `inreview/src/content/stress/<target>/index.md`, set `authors: ["<handle>"]`, and populate `stressReport`.
   - Every `impacts[].evidencePath` (e.g. `$.tests.perf_buffer_saturation.drop_rate_pct`) is **resolved directly against the committed JSON file on disk** at build time (`EvidenceBacked<S, R>`) and must match `evidenceValue` verbatim — fabricated or mismatched numbers fail the build.
   - All 5 standardized Stress UI components (`TargetSpecCard`, `StressPipeline`, `SignalVsRealityLens`, `StressorDiff`, and `EvidenceReceiptDrawer`) render automatically from `stressReport`.
   - Regular non-STRESS blog posts in `inreview` do not use `stressReport` and live outside `src/content/stress/`.
   - Never create standalone `.html` articles inside `stress-harness/`.

## Build-Time Verification Gates (All Must Pass Before Merge)

Every PR is mechanically gated by:
1. `node stress-harness/scripts/verify-evidence.mjs` — verifies zero stray HTML, committed PoCs, valid raw JSONs, `summary.json` assertions, and article parity.
2. `(cd inreview && bun run build)` — runs:
   - `oxlint` (`@gdp-ts/core/lint/oxlint` anti-forgery rules — blocks bypassing or forging proofs)
   - `astro check` (TypeScript + `src/proofs/mistakes.ts` compile-time negative tests)
   - `astro build` (executes `ValidStressReport<R>`, `HasCommittedPoc<S>`, and `EvidenceBacked<S, R>` against live committed PoCs and raw JSONs on disk)
