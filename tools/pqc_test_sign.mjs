// SIGNED MANIFESTS FOR THE REGRESSION HARNESSES (post-quantum spec section 7;
// the orchestrator's direction of 2026-12-03, M2). A Client built from this
// source refuses an unsigned manifest, a lower serial and an equal serial with
// another message (src/shared/manifest_signature.hpp), and no development
// seam relaxes that. So the harnesses that serve manifests run the
// NON-SHIPPING PQC TEST BUILD (tests\pqc_test_build\build.ps1 ->
// build\Release\x64\pqc-test\), whose key table is a throwaway TEST table,
// and sign what they serve with that test key through the ONE signer,
// v2_mvp/helpers/hybrid_sign.mjs, using its test seams only:
//   --key <build\pqc-test-gen\manifest_test_key.json>
//   --registry <build\pqc-test-gen\test_registry.json>
//   --test-urls loopback   (the harness package urls are 127.0.0.1)
// The custody key is never read here, and the signer refuses a loopback url
// for any key a shipped registry names.
//
// Serial: every call that SIGNS gets a serial above the previous one in this
// process (max(now, previous + 1)), so a harness that changes what it serves
// is modelling a NEW publication. `signedFor` returns the SAME signed text for
// the same content as the last call (a Client polling the same manifest sees
// the identical signed message), and signs afresh when the content changes.
// Re-serving an OLDER signed text (`replay`) is the downgrade a Client
// refuses.

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
export const GEN = path.join(repo, "build", "pqc-test-gen");
export const TEST_BUILD = path.join(repo, "build", "Release", "x64", "pqc-test");
export const TEST_CLIENT = path.join(TEST_BUILD, "virule-client.exe");
export const TEST_SERVICE = path.join(TEST_BUILD, "ViruleService.exe");
const SIGNER = path.resolve(repo, "..", "v2_mvp", "helpers", "hybrid_sign.mjs");
const WORK = fs.mkdtempSync(path.join(os.tmpdir(), "virule-pqc-test-sign-"));

let lastSerial = 0;
const last = { admin: { text: "", signed: "" }, client: { text: "", signed: "" } };

/** Whether the PQC test build and its keys exist (the harness says what to run if not). */
export function testBuildReady() {
  return fs.existsSync(TEST_CLIENT) && fs.existsSync(path.join(GEN, "manifest_test_key.json")) &&
    fs.existsSync(path.join(GEN, "test_registry.json")) && fs.existsSync(SIGNER);
}

export function requireTestBuild() {
  if (testBuildReady()) return;
  console.error("The PQC test build is missing. Build it first (never published):\n" +
    "  powershell -ExecutionPolicy Bypass -File tests\\pqc_test_build\\build.ps1");
  process.exit(2);
}

/** Sign `obj` (a canonical compact manifest of `kind`) NOW, with a serial above the last. */
export function signNew(kind, obj) {
  const text = JSON.stringify(obj);
  const inFile = path.join(WORK, `in-${process.pid}.json`);
  const outFile = path.join(WORK, `out-${process.pid}.json`);
  fs.writeFileSync(inFile, text, "latin1");
  try { fs.rmSync(outFile, { force: true }); } catch { /* absent */ }
  execFileSync(process.execPath, [SIGNER, "sign", "--env", "staging", "--kind", kind, "--in", inFile, "--out", outFile,
    "--live-serial", String(lastSerial), "--key", path.join(GEN, "manifest_test_key.json"),
    "--registry", path.join(GEN, "test_registry.json"), "--test-urls", "loopback"], { stdio: ["ignore", "ignore", "inherit"] });
  const signed = fs.readFileSync(outFile, "latin1");
  const m = signed.match(/"serial":([0-9]+),"signature":"vh1\./);
  if (!m) throw new Error("the signer wrote no serial");
  lastSerial = Number(m[1]);
  last[kind] = { text, signed };
  return signed;
}

/** The signed text for `obj`: the same as before while the content is unchanged, else a new signature. */
export function signedFor(kind, obj) {
  const text = JSON.stringify(obj);
  return text === last[kind].text ? last[kind].signed : signNew(kind, obj);
}

/** The serial of a signed text. */
export function serialOf(signed) {
  const m = signed.match(/"serial":([0-9]+),/);
  return m ? Number(m[1]) : 0;
}
