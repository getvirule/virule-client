// Assembles the Windows 11 STAGING QA laptop bundle (owner continuation
// 2026-12-04, item 1) into virule-client\build\qa-laptop\ (git-ignored;
// Dropbox carries it to the laptop). Self-contained: the harnesses and their
// imports, the NON-SHIPPING PQC test build and its THROWAWAY test key and
// registry (never custody), what v2_mvp/helpers/hybrid_sign.mjs needs, the
// permanent signed STAGING Setup (copied, never rebuilt or re-signed), the
// QA rollover seed tool, the runner and INSTRUCTIONS.md.
//
// The bundle mirrors the development tree under dev\ so every harness finds
// its files by the same relative paths as in the repository:
//   dev\VIRULE\virule-client\{tools, src\shared\version.h, build\...}
//   dev\VIRULE\v2_mvp\helpers\hybrid_sign.mjs
//   dev\VIRULE_BACKEND\src\crypto\hybrid_public_keys.json (PUBLIC keys)
//
//   node tools/qa_laptop/make_bundle.mjs [--check-only]
// Build the test flavor first: tests\pqc_test_build\build.ps1. --check-only
// runs every check and writes nothing.

import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const client = path.resolve(here, "..", "..");
const VIRULE = path.resolve(client, "..");
const DEV = path.resolve(VIRULE, "..");
const OUT = path.join(client, "build", "qa-laptop");
const MARKER = "VIRULE-PQC-TEST-HYBRID-KEYS-NEVER-RELEASE";
const STAGING_HOST = "virule-api-staging.heath-michaels9441.workers.dev";

const files = [
  // [source, path inside dev\]
  ...["residency_test.mjs", "client_requirement_test.mjs", "self_update_test.mjs", "client_repair_test.mjs",
    "pqc_test_sign.mjs", "sandbox_profile.mjs", "qa_rollover_seed.mjs"]
    .map((n) => [path.join(client, "tools", n), `VIRULE/virule-client/tools/${n}`]),
  [path.join(client, "src", "shared", "version.h"), "VIRULE/virule-client/src/shared/version.h"],
  [path.join(client, "build", "Release", "x64", "pqc-test", "virule-client.exe"), "VIRULE/virule-client/build/Release/x64/pqc-test/virule-client.exe"],
  [path.join(client, "build", "Release", "x64", "pqc-test", "ViruleService.exe"), "VIRULE/virule-client/build/Release/x64/pqc-test/ViruleService.exe"],
  // THE PERMANENT SIGNED STAGING SETUP, from its canonical place (verified below).
  [path.join(client, "release", "setup", "staging", "Virule-Setup.exe"), "VIRULE/virule-client/build/Release/x64/staging/Virule-Setup.exe"],
  [path.join(client, "build", "pqc-test-gen", "manifest_test_key.json"), "VIRULE/virule-client/build/pqc-test-gen/manifest_test_key.json"],
  [path.join(client, "build", "pqc-test-gen", "test_registry.json"), "VIRULE/virule-client/build/pqc-test-gen/test_registry.json"],
  [path.join(VIRULE, "v2_mvp", "helpers", "hybrid_sign.mjs"), "VIRULE/v2_mvp/helpers/hybrid_sign.mjs"],
  [path.join(DEV, "VIRULE_BACKEND", "src", "crypto", "hybrid_public_keys.json"), "VIRULE_BACKEND/src/crypto/hybrid_public_keys.json"],
];
const top = [["Run-QaLaptopTests.ps1"], ["INSTRUCTIONS.md"], ["qa-seed.cmd"]].map(([n]) => [path.join(here, n), n]);

function fail(msg) { console.error("make_bundle: " + msg); process.exit(1); }
const sha = (f) => crypto.createHash("sha256").update(fs.readFileSync(f)).digest("hex");
const contains = (f, text) => { const b = fs.readFileSync(f); return b.includes(Buffer.from(text, "latin1")) || b.includes(Buffer.from(text, "utf16le")); };

for (const [src] of [...files, ...top]) {
  if (/VIRULE_SECURITY/i.test(src)) fail("refusing a custody path: " + src);
  if (!fs.existsSync(src)) fail("missing: " + src + (src.includes("pqc-test") ? " (run tests\\pqc_test_build\\build.ps1)" : ""));
}
// The test build is the test build, and the Setup is the staging Setup.
const testClient = files.find(([, d]) => d.endsWith("pqc-test/virule-client.exe"))[0];
if (!contains(testClient, MARKER)) fail("the pqc-test client does not carry the test marker");
const setup = files.find(([, d]) => d.endsWith("staging/Virule-Setup.exe"))[0];
if (!contains(setup, STAGING_HOST) && !contains(setup, "virule-staging-releases")) fail("the Setup is not the staging Setup");
// ...and it is THE permanent signed staging Setup (release\setup\canonical_setup.json):
// the same size and SHA-256, never the production one, and Authenticode
// valid with the recorded signer thumbprint.
const canonical = JSON.parse(fs.readFileSync(path.join(client, "release", "setup", "canonical_setup.json"), "utf8").replace(/^﻿/, ""));
const want = canonical.staging || {};
if (!/^[0-9a-f]{64}$/.test(want.sha256 || "")) fail("canonical_setup.json has no staging sha256");
if (sha(setup) !== want.sha256 || fs.statSync(setup).size !== want.size) fail("the Setup is not the canonical staging Setup (sha256/size differ from release\\setup\\canonical_setup.json)");
if (canonical.production && sha(setup) === canonical.production.sha256) fail("the Setup is the PRODUCTION Setup");
let sig = "";
try {
  sig = execFileSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command",
    "$s=Get-AuthenticodeSignature -LiteralPath $env:QA_BUNDLE_SETUP;'{0}|{1}' -f $s.Status,$s.SignerCertificate.Thumbprint"],
  { env: { ...process.env, QA_BUNDLE_SETUP: setup }, stdio: ["ignore", "pipe", "pipe"] }).toString().trim();
} catch { /* reported below */ }
const [sigStatus, thumb] = sig.split("|");
if (sigStatus !== "Valid" || (thumb || "").toUpperCase() !== String(want.signerThumbprint || "").toUpperCase()) {
  fail(`the Setup's Authenticode signature is not the recorded one (${sig || "unreadable"}; expected Valid|${want.signerThumbprint})`);
}
// The test key is a throwaway test key, not a shipped one.
const testKey = JSON.parse(fs.readFileSync(files.find(([, d]) => d.endsWith("manifest_test_key.json"))[0], "utf8"));
const shipped = JSON.parse(fs.readFileSync(files.find(([, d]) => d.endsWith("hybrid_public_keys.json"))[0], "utf8"));
if ((shipped.keys || []).some((k) => k.kid === testKey.kid)) fail("the test key's kid is a shipped kid");
// The test flavor must be built from the current version.h.
const version = (fs.readFileSync(files.find(([, d]) => d.endsWith("version.h"))[0], "utf8").match(/VIRULE_CLIENT_VERSION_STRING\s+"([^"]+)"/) || [])[1];
if (!version) fail("version.h has no VIRULE_CLIENT_VERSION_STRING");
// The test flavor must be built from the CURRENT Client source: no file
// under src\ (nor the vendored core it compiles) may be newer than it.
const newest = [path.join(client, "src"), path.join(client, "third_party", "virule_core")].flatMap((root) => {
  const out = [];
  const walk = (d) => { for (const e of fs.readdirSync(d, { withFileTypes: true })) {
    const f = path.join(d, e.name);
    if (e.isDirectory()) walk(f); else if (/\.(c|cc|cpp|h|hpp|rc|manifest)$/i.test(e.name)) out.push(f);
  } };
  if (fs.existsSync(root)) walk(root);
  return out;
}).map((f) => [f, fs.statSync(f).mtimeMs]).sort((a, b) => b[1] - a[1])[0];
for (const exe of [testClient, files.find(([, d]) => d.endsWith("pqc-test/ViruleService.exe"))[0]]) {
  if (newest && fs.statSync(exe).mtimeMs < newest[1]) {
    fail(`the pqc-test build is older than the Client source (${path.relative(client, newest[0])} changed ${new Date(newest[1]).toISOString()}, ` +
      `${path.basename(exe)} built ${fs.statSync(exe).mtime.toISOString()}): rebuild it (tests\\pqc_test_build\\build.ps1)`);
  }
}
if (process.argv.includes("--check-only")) {
  console.log(`check-only: every bundle check passed (test Client ${version}, test key ${testKey.kid}, staging Setup ${want.setupVersion} signed ${thumb}); nothing written`);
  process.exit(0);
}

// The folder is synced (Dropbox holds handles on it): never remove the root;
// replace every bundle file in place (with retries) and remove only files
// that are no longer part of the bundle. results\ is the owner's and is kept.
const sleepSync = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
function retry(fn, what) {
  for (let i = 0; ; i++) {
    try { return fn(); } catch (e) {
      if (i >= 20 || !["EPERM", "EBUSY", "EACCES"].includes(e.code)) fail(`${what}: ${e.message}`);
      sleepSync(500);
    }
  }
}
const wanted = new Set([...files.map(([, rel]) => path.join(OUT, "dev", ...rel.split("/"))), ...top.map(([, rel]) => path.join(OUT, rel)),
  path.join(OUT, "BUNDLE.txt")].map((p) => p.toLowerCase()));
const walk = (dir) => (fs.existsSync(dir) ? fs.readdirSync(dir, { withFileTypes: true }).flatMap((d) =>
  d.isDirectory() ? walk(path.join(dir, d.name)) : [path.join(dir, d.name)]) : []);
fs.mkdirSync(OUT, { recursive: true });
for (const f of walk(OUT)) {
  if (f.toLowerCase().startsWith(path.join(OUT, "results").toLowerCase() + path.sep)) continue;
  if (!wanted.has(f.toLowerCase())) retry(() => fs.rmSync(f, { force: true }), "remove stale " + f);
}
const manifest = [];
for (const [src, rel] of files) {
  const dst = path.join(OUT, "dev", ...rel.split("/"));
  fs.mkdirSync(path.dirname(dst), { recursive: true });
  retry(() => fs.copyFileSync(src, dst), "copy " + rel);
  if (sha(dst) !== sha(src)) fail("copy mismatch: " + rel);
  manifest.push(`${sha(dst)}  dev/${rel}`);
}
for (const [src, rel] of top) {
  retry(() => fs.copyFileSync(src, path.join(OUT, rel)), "copy " + rel);
  if (sha(path.join(OUT, rel)) !== sha(src)) fail("copy mismatch: " + rel);
  manifest.push(`${sha(path.join(OUT, rel))}  ${rel}`);
}
let commit = "", tree = "(tree state unknown)";
try {
  commit = execFileSync("git", ["-C", client, "rev-parse", "--short", "HEAD"], { stdio: ["ignore", "pipe", "ignore"] }).toString().trim();
  const dirty = execFileSync("git", ["-C", client, "status", "--porcelain"], { stdio: ["ignore", "pipe", "ignore"] }).toString().trim();
  tree = dirty ? "(with uncommitted changes)" : "(clean tree)";
} catch { /* none */ }
fs.writeFileSync(path.join(OUT, "BUNDLE.txt"),
  `VIRULE staging QA laptop bundle\nmade ${new Date().toISOString()} from virule-client ${commit || "(unknown)"} ${tree}\n` +
  `test Client ${version} (NON-SHIPPING PQC test build; throwaway test key ${testKey.kid})\n\nsha256 of every file:\n` + manifest.join("\n") + "\n");
fs.mkdirSync(path.join(OUT, "results"), { recursive: true });
console.log(`bundle: ${OUT}\n${manifest.length} files; test Client ${version}; test key ${testKey.kid}`);
