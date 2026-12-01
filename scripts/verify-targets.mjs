#!/usr/bin/env node
// SPDX-License-Identifier: BSD-2-Clause
/**
 * verify-targets.mjs
 *
 * Standalone tamper-evident verification gate for tatewari/targets/:
 *   1. Hard boundary: ZERO blog .html files anywhere in the repository
 *   2. stress-post.v1 schema parity across summary.json and raw JSON artifacts
 *   3. Committed PoC/harness existence AND syntax/AST validation (Python, Bash, Node)
 *   4. SHA-256 cryptographic digest verification for every committed PoC and raw JSON
 *   5. Verbatim JSONPath extraction & matching for every summary.json assertion
 *
 * Usage:
 *   node scripts/verify-targets.mjs          # verify everything (exits 1 on mismatch)
 *   node scripts/verify-targets.mjs --seal   # compute & write SHA-256 artifact manifests
 */

import crypto from "node:crypto"
import { execFileSync } from "node:child_process"
import fs from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const REPO_ROOT = path.resolve(__dirname, "..")
const TARGETS_DIR = path.join(REPO_ROOT, "targets")
const SEAL_MODE = process.argv.includes("--seal")

const ALLOWED_LAYERS = new Set([
  "kernel-ebpf",
  "runtime-agent",
  "llm-model",
  "guardrail",
  "network-proxy",
  "hardware-tee",
  "api-service",
])
const ALLOWED_MODES = new Set(["enforce", "observe", "attest", "filter"])
const POC_EXTS = new Set([".py", ".sh", ".ts", ".mts", ".js", ".mjs", ".go", ".rs", ".c", ".cc", ".cpp", ".java", ".rb"])
const POC_NAMES = new Set(["Makefile", "Dockerfile"])
const IGNORED_DIRS = new Set(["results", ".git", "node_modules", "__pycache__"])

const errors = []
const checks = []

function pass(msg) {
  checks.push(`  ✓ ${msg}`)
}

function fail(msg) {
  errors.push(`  ✗ ${msg}`)
}

function sha256File(absPath) {
  const buf = fs.readFileSync(absPath)
  return {
    sha256: crypto.createHash("sha256").update(buf).digest("hex"),
    bytes: buf.length,
  }
}

function readJson(filePath) {
  try {
    return JSON.parse(fs.readFileSync(filePath, "utf8"))
  } catch (err) {
    fail(`Invalid JSON in ${path.relative(REPO_ROOT, filePath)}: ${err.message}`)
    return null
  }
}

function getByJsonPath(obj, rawPath) {
  const normalized = rawPath.startsWith("$.") ? rawPath.slice(2) : rawPath
  const tokens = []
  for (const segment of normalized.split(".")) {
    if (!segment) return undefined
    const m = /^([^[\]]+)(?:\[(\d+)\])?$/.exec(segment)
    if (!m) return undefined
    const [, key, idxStr] = m
    if (/^\d+$/.test(key) && idxStr === undefined) {
      tokens.push(Number(key))
    } else {
      tokens.push(key)
      if (idxStr !== undefined) tokens.push(Number(idxStr))
    }
  }
  return tokens.reduce((acc, tok) => (acc == null ? undefined : acc[tok]), obj)
}

function assertEq(label, actual, expected) {
  if (actual === expected) {
    pass(`${label}: ${JSON.stringify(actual)}`)
  } else {
    fail(`${label}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`)
  }
}

function walkPocFiles(targetDir) {
  const found = []
  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue
        walk(path.join(dir, entry.name))
      } else if (POC_NAMES.has(entry.name) || POC_EXTS.has(path.extname(entry.name).toLowerCase())) {
        const abs = path.join(dir, entry.name)
        if (fs.statSync(abs).size >= 32) {
          found.push(path.relative(targetDir, abs).replaceAll(path.sep, "/"))
        }
      }
    }
  }
  walk(targetDir)
  return found.sort()
}

function syntaxCheckPoc(slug, targetDir, relFile) {
  const abs = path.join(targetDir, relFile)
  const ext = path.extname(relFile).toLowerCase()
  try {
    if (ext === ".py") {
      execFileSync("python3", ["-c", "import ast, sys; ast.parse(open(sys.argv[1], 'r', encoding='utf-8').read())", abs], {
        stdio: "pipe",
      })
      pass(`targets/${slug}/${relFile} Python AST valid`)
    } else if (ext === ".sh") {
      execFileSync("bash", ["-n", abs], { stdio: "pipe" })
      pass(`targets/${slug}/${relFile} Bash syntax valid`)
    } else if (ext === ".js" || ext === ".mjs") {
      execFileSync("node", ["--check", abs], { stdio: "pipe" })
      pass(`targets/${slug}/${relFile} Node syntax valid`)
    }
  } catch (err) {
    fail(`targets/${slug}/${relFile} failed syntax validation: ${err.stderr?.toString().trim() || err.message}`)
  }
}

function walkForHtml(dir, found = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === ".git" || entry.name === "node_modules" || entry.name === ".venv") continue
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) walkForHtml(full, found)
    else if (entry.name.toLowerCase().endsWith(".html")) found.push(path.relative(REPO_ROOT, full))
  }
  return found
}

const strayHtml = walkForHtml(REPO_ROOT)
if (strayHtml.length > 0) {
  fail(`Blog/HTML files found in weapon repo: ${strayHtml.join(", ")}`)
} else {
  pass("Zero .html files in repository")
}

const targetDirs = fs
  .readdirSync(TARGETS_DIR, { withFileTypes: true })
  .filter((d) => d.isDirectory() && !d.name.startsWith("_"))
  .map((d) => d.name)
  .sort()

if (targetDirs.length === 0) {
  fail("No targets found under targets/")
}

for (const slug of targetDirs) {
  const targetDir = path.join(TARGETS_DIR, slug)
  const summaryPath = path.join(targetDir, "summary.json")
  if (!fs.existsSync(summaryPath)) {
    fail(`targets/${slug}/summary.json is missing`)
    continue
  }

  const summary = readJson(summaryPath)
  if (!summary) continue

  const pocFiles = walkPocFiles(targetDir)

  if (SEAL_MODE) {
    const manifest = []
    for (const rel of pocFiles) {
      manifest.push({ path: rel, role: "poc", ...sha256File(path.join(targetDir, rel)) })
    }
    for (const rel of summary.rawFiles || []) {
      const abs = path.join(targetDir, rel)
      if (fs.existsSync(abs)) {
        manifest.push({ path: rel, role: "raw-json", ...sha256File(abs) })
      }
    }
    summary.artifacts = manifest
    fs.writeFileSync(summaryPath, `${JSON.stringify(summary, null, 2)}\n`, "utf8")
    console.log(`Sealed ${manifest.length} SHA-256 artifact digests in targets/${slug}/summary.json`)
  }

  for (const req of ["schemaVersion", "target", "product", "maker", "category", "targetMeta", "measured", "rawFiles", "assertions", "artifacts"]) {
    if (summary[req] === undefined || summary[req] === null || summary[req] === "") {
      fail(`targets/${slug}/summary.json missing required field "${req}"`)
    }
  }

  assertEq(`targets/${slug}/summary.json schemaVersion`, summary.schemaVersion, "stress-post.v1")
  assertEq(`targets/${slug}/summary.json target`, summary.target, slug)

  if (summary.targetMeta) {
    const tm = summary.targetMeta
    if (ALLOWED_LAYERS.has(tm.layer)) pass(`targets/${slug} targetMeta.layer valid (${tm.layer})`)
    else fail(`targets/${slug} targetMeta.layer invalid: ${JSON.stringify(tm.layer)}`)
    if (ALLOWED_MODES.has(tm.enforcementMode)) pass(`targets/${slug} targetMeta.enforcementMode valid (${tm.enforcementMode})`)
    else fail(`targets/${slug} targetMeta.enforcementMode invalid: ${JSON.stringify(tm.enforcementMode)}`)
  }

  if (pocFiles.length === 0) {
    fail(`targets/${slug}/ contains zero committed PoC or harness source files`)
  } else {
    pass(`targets/${slug}/ has ${pocFiles.length} committed PoC/harness file(s)`)
    for (const rel of pocFiles) syntaxCheckPoc(slug, targetDir, rel)
  }

  const rawMap = new Map()
  for (const rel of summary.rawFiles || []) {
    const abs = path.join(targetDir, rel)
    if (!fs.existsSync(abs)) {
      fail(`targets/${slug}/${rel} does not exist`)
      continue
    }
    const parsed = readJson(abs)
    if (parsed) {
      rawMap.set(rel, parsed)
      pass(`targets/${slug}/${rel} valid JSON`)
    }
  }

  const artifacts = Array.isArray(summary.artifacts) ? summary.artifacts : []
  if (artifacts.length === 0) {
    fail(`targets/${slug}/summary.json has empty artifacts SHA-256 manifest`)
  } else {
    const sealedPaths = new Set()
    for (const entry of artifacts) {
      const abs = path.join(targetDir, entry.path)
      if (!fs.existsSync(abs)) {
        fail(`targets/${slug}/summary.json artifact missing on disk: ${entry.path}`)
        continue
      }
      const actual = sha256File(abs)
      if (actual.sha256 !== entry.sha256 || actual.bytes !== entry.bytes) {
        fail(`targets/${slug}/${entry.path} SHA-256 mismatch (expected ${entry.sha256}, got ${actual.sha256})`)
      } else {
        pass(`targets/${slug}/${entry.path} SHA-256 verified`)
      }
      sealedPaths.add(entry.path)
    }
    for (const rel of [...pocFiles, ...(summary.rawFiles || [])]) {
      if (!sealedPaths.has(rel)) {
        fail(`targets/${slug}/${rel} is missing from summary.json artifacts manifest`)
      }
    }
  }

  for (const rule of summary.assertions || []) {
    const raw = rawMap.get(rule.file)
    if (!raw) {
      fail(`targets/${slug} assertion references unloaded file "${rule.file}"`)
      continue
    }
    const actual = getByJsonPath(raw, rule.path)
    assertEq(`targets/${slug} ${rule.file}:${rule.path}`, actual, rule.equals)
  }
}

console.log(`verify-targets: ${checks.length} checks passed, ${errors.length} failed`)
if (errors.length > 0) {
  console.error("\nFailures:")
  for (const e of errors) console.error(e)
  process.exit(1)
}
