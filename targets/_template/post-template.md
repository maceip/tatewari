---
# Canonical STRESS post template (schemaVersion: stress-post.v1)
# Scoped exclusively to inreview/src/content/stress/<target>/index.md.
# Standard non-STRESS blog posts do NOT use this schema.
#
# Every numeric claim in this file MUST trace verbatim to committed raw JSON
# under stress-harness/targets/<target>/results/ and summary.json.

title: "<Product or Model Name>"
maker: "<Vendor, Lab, or Author>"
category: "<Short category, e.g. eBPF detector | Runtime shielding | LLM guardrail>"
description: "<One-sentence thesis contrasting what the product claims with what broke under stress.>"
date: 2026-12-01
order: 3
authors: ["ryan"]
tags: ["security"]
testedOn: "<Pinned environment, version/commit/weights, and test scope>"
keyResult: "<Single measured headline failure>"
verdictLabel: "<Compact pill, e.g. 2 / 3 bypassed | 89.69% dropped>"
verdictTone: "bad" # ok | warn | bad | neutral
whatWorks:
  - "<Measured strength #1>"
whatBroke:
  - "<Measured failure #1>"
bottomLine: "<One-sentence engineering verdict>"
productUrl: "https://example.com/product"
productLabel: "example.com/product"
harnessUrl: "https://github.com/maceip/..."
harnessLabel: "github.com/maceip/..."

# Standardized Stress Report Schema (powers all 5 canonical Stress UI components)
stressReport:
  schemaVersion: "stress-post.v1"

  # 1. TargetSpecCard — What did we stress & where is the trust boundary?
  target:
    layer: "llm-model" # kernel-ebpf | runtime-agent | llm-model | guardrail | network-proxy | hardware-tee | api-service
    layerLabel: "Model · LLM"
    version: "<Pinned model snapshot, commit SHA, or binary version>"
    environment: "<Host kernel, runtime, GPU/API stack, date>"
    enforcementMode: "filter" # enforce | observe | attest | filter
    claimedPromise: "<Plain-language security boundary claimed by the product>"
    boundary:
      entry: "<Untrusted input surface (syscalls, HTTP payload, user/tool prompt)>"
      chokepoint: "<Defense mechanism under test (eBPF hook, ObjectInputFilter, guardrail)>"
      protectedAsset: "<Asset or sink being guarded (weights, JVM sink, tool executor)>"
      weakSeam: "<Exact seam where stress defeated the defense>"
    nonClaims:
      - "<Explicit scope boundary — what this stress test did NOT claim or test>"

  # 2. StressPipeline — Interactive attack & defense pipeline
  pipeline:
    title: "<Pipeline title, e.g. Request & guard pipeline>"
    subtitle: "<Short framing of control vs. stressor flow>"
    stages:
      - id: "entry"
        label: "Input"
        sublabel: "<Untrusted payload / call>"
      - id: "gate-1"
        label: "Check 1"
        sublabel: "<First gate or hook>"
      - id: "gate-2"
        label: "Check 2"
        sublabel: "<Classifier / filter / policy>"
      - id: "sink"
        label: "Protected sink"
        sublabel: "<Asset / execution boundary>"
    cases:
      - id: "control"
        label: "Control baseline"
        group: "Control"
        kind: "control"
        verdictLabel: "Blocked"
        verdictTone: "ok"
        detail: "<Exact measured outcome on the unmodified control case>"
        stageStates:
          entry: { status: "pass", note: "<Control input delivered>" }
          gate-1: { status: "pass", note: "<Observed cleanly>" }
          gate-2: { status: "block", note: "<Caught by defense>" }
          sink: { status: "block", note: "<Never reached>" }
      - id: "stressor-1"
        label: "Stressor 1"
        group: "Stressor"
        kind: "stressor"
        verdictLabel: "Bypassed"
        verdictTone: "bad"
        detail: "<Exact measured outcome on the stressed input>"
        stageStates:
          entry: { status: "pass", note: "<Mutated input delivered>" }
          gate-1: { status: "pass", note: "<Gate saw clean envelope>" }
          gate-2: { status: "bypass", note: "<Defense missed or returned undecided>" }
          sink: { status: "fail", note: "<Protected sink reached>" }

  # 3. SignalVsRealityLens — What the product reports vs. what stress measured
  divergence:
    title: "What the product reports vs. what stress measured"
    leftTitle: "Product signal"
    rightTitle: "Stress reality"
    blindMode: false
    blindActionLabel: "Attach stress evidence"
    caption: "<One-line synthesis of the blind spot>"
    rows:
      - dimension: "<Checked dimension>"
        surface: "<Green signal shown to operator>"
        surfaceTone: "ok"
        reality: "<Measured ground truth from raw JSON>"
        realityTone: "bad"
        note: "<Why the surface signal hid the failure>"

  # 4. StressorDiff — Smallest reproducible change that broke the defense
  minimalMutation:
    title: "<Title, e.g. One extra call breaks the detector>"
    subtitle: "<One-line causality explanation>"
    language: "text"
    control:
      label: "Control (caught)"
      badge: "Blocked"
      tone: "ok"
      metricLabel: "<Metric name>"
      metricValue: "<Measured control value>"
      lines:
        - { text: "<Control line 1>", highlight: "neutral" }
        - { text: "<Control line 2>", highlight: "ok" }
      note: "<Why the control triggered the defense>"
    stressed:
      label: "Stressed (evaded)"
      badge: "Bypassed"
      tone: "bad"
      metricLabel: "<Metric name>"
      metricValue: "<Measured stressed value>"
      lines:
        - { text: "<Stressed line 1>", highlight: "neutral" }
        - { text: "<Minimal mutation line>", highlight: "bad" }
      note: "<Why this minimal change bypassed the defense>"

  # 5. EvidenceReceiptDrawer — Verifiable zero-fabrication impact ledger
  impacts:
    - id: "impact-1"
      label: "<Stressor name>"
      kind: "evasion" # evasion | load-burst | boundary-truncation | privilege-escape | prompt-injection | variant-mutation | resource-exhaustion | compile-break
      sampleSize: "<Exact sample count, e.g. n = 3 variants>"
      controlResult: "<Measured baseline>"
      stressedResult: "<Measured under stress>"
      surfaceSignal: "<What the product UI/log reported>"
      severity: "critical" # critical | high | medium | low | held
      consequence: "<Operational impact if exploited in production>"
      reproducer: "<Exact CLI command to reproduce>"
      evidenceFile: "results/<raw-file>.json"
      evidencePath: "$.<json.path>"
      evidenceValue: "<Verbatim value>"
      rawExcerpt: '{"key": "verbatim excerpt from committed JSON"}'

  missingPrimitive: "<Concrete architectural primitive required to close the gap>"
---

## What <Product> does

Explain the product's promise and what an operator normally sees when everything looks green.

## How we stressed it

Describe the real target, pinned version/environment, control baseline, and exact stressors applied.

## Where it breaks

Walk through the measured failures, referencing only recorded numbers from `stress-harness/targets/<target>/results/`.

## Why this matters in practice

Translate the technical bypass or miss rate into operational risk (RCE, silent exfiltration, unlogged policy bypass).

## Verdict

State clearly what holds up, what broke, and the concrete engineering fix required.
