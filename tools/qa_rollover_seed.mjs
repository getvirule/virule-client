// QA ROLLOVER SEED, STAGING ONLY (owner continuation 2026-12-04, item 4:
// "Verify automatic one-time QA key rollover on non-sandboxed staging
// installations, including existing tester relationships and developer
// issuer pins").
//
// Staging holds no QA relationships made by pre-post-quantum software, and
// the one-time rollover converts only what existed STRICTLY BEFORE it
// (VIRULE_BACKEND docs/QA_ACCESS.md "THE ONE-TIME ROLLOVER"). This tool
// reproduces exactly what pre-PQC software sent, on the QA laptop, as the
// Windows user it runs as:
//   - developer-invite: what the Desktop's Copy Link sent before PQC,
//     POST /v1/qa/invite {organization_id, tester_id, organization_name,
//     game_name, developer_public_key, timestamp, developer_signature}, the
//     Ed25519 proof over `virule-qa-invite.v1|<org>|<tester>|<timestamp>` and
//     NO hybrid_proof: a LEGACY relationship pinned to this machine's key;
//   - tester-redeem: what Client 0.9.35 sent, POST /v1/qa/redeem {token,
//     developer_public_key, timestamp, developer_signature} over
//     `virule-qa-redeem.v2|<token>|<timestamp>`, NO hybrid_proof: a LEGACY
//     binding; the service-signed v2 credential is verified (the staging
//     service key) and written to this user's real qa_tester.cred exactly
//     as Client 0.9.35 wrote it (shared/qa_credential.hpp save).
// The signing key is the machine's REAL dev_machine.cred key, recovered
// with DPAPI as this Windows user (entropy = the credential's install id,
// as the Desktop and the Client protect it). The private seed lives only in
// this process's memory and the PowerShell child that unprotects it; it is
// never printed, logged, written or copied.
//
// ORDER (the reason the tool exists): seed BEFORE the key enrolls. The
// tester seeds before its updated Client makes its `tester` rollover (it
// makes one only once a legacy credential exists, so a Client that started
// before the seed has not); the developer seeds before its updated Desktop
// starts (the Desktop makes its `issuer` rollover at every start until
// enrolled). The tool refuses when this computer's own rollover record
// shows the role already enrolled for this key.
//
// Commands (INSTRUCTIONS.md in the QA-laptop bundle has the owner's steps):
//   status                       this user's key (public, safe to send), stores, records
//   developer-pick --list        the Desktop's games and QA testers (read-only, Desktop closed)
//   developer-pick --game "<title>" --tester "<full name>"
//   developer-reset-identity     set this user's machine identity aside (Desktop closed)
//   developer-invite             the legacy invite (Desktop closed)
//   tester-redeem                the legacy redeem + qa_tester.cred
//   collect --role developer|tester   the log lines and record files to send back
// Options: --handoff=<folder> (default C:\Users\Public\Documents\VIRULE-QA-SEED,
// shared by the two Windows users). Test-only (tools/qa_rollover_seed_test.mjs):
// --test-api=http://127.0.0.1:<port> with --service-public-key, --security-dir,
// --data-dir; never with the staging service.

import { execFileSync, spawn } from "node:child_process";
import { createPrivateKey, createPublicKey, randomBytes, sign as edSign, verify as edVerify } from "node:crypto";
import net from "node:net";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const STAGING_API = "https://virule-api-staging.heath-michaels9441.workers.dev";
// The staging VIRULE service key (virule_core launch_policy.hpp
// kViruleEmbargoPublicKeyHex, VIRULE_ENV_STAGING): it signs the v2 tester credential.
export const STAGING_SERVICE_KEY = "13d5379c752210233590f308b6e4826f9ca5ee1bfeb489d8594b51c6641a5681";
const HEX32 = /^[0-9a-f]{32}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

class Refusal extends Error {}

// ---- options ----
function parse(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const m = argv[i].match(/^--([a-z-]+)(?:=(.*))?$/);
    if (!m) { out._.push(argv[i]); continue; }
    if (m[2] !== undefined) out[m[1]] = m[2];
    else if (i + 1 < argv.length && !argv[i + 1].startsWith("--") && out._.length > 0) out[m[1]] = argv[++i];
    else out[m[1]] = true;
  }
  return out;
}
function settings(o) {
  const test = typeof o["test-api"] === "string";
  if (test && !/^http:\/\/127\.0\.0\.1:\d{1,5}$/.test(o["test-api"])) throw new Refusal("--test-api must be http://127.0.0.1:<port>");
  for (const k of ["service-public-key", "security-dir", "data-dir", "test-as-user", "test-bridge-port", "test-client-cmd", "test-timeout-ms"]) {
    if (o[k] !== undefined && !test) throw new Refusal(`--${k} is a test option (only with --test-api)`);
  }
  if (o.api !== undefined) throw new Refusal("the API is fixed: staging only");
  const local = process.env.LOCALAPPDATA || "";
  const data = test && o["data-dir"] ? path.resolve(o["data-dir"]) : path.join(local, "VIRULE");
  return {
    test,
    api: test ? o["test-api"] : STAGING_API,
    serviceKey: test ? String(o["service-public-key"] || "") : STAGING_SERVICE_KEY,
    data,
    security: test && o["security-dir"] ? path.resolve(o["security-dir"]) : path.join(data, "security"),
    handoff: path.resolve(o.handoff || "C:\\Users\\Public\\Documents\\VIRULE-QA-SEED"),
    // The Windows user the command runs as (each mutating command names its own).
    user: test && typeof o["test-as-user"] === "string" ? o["test-as-user"] : os.userInfo().username,
    // The VIRULE Client this user runs (real: port 47612 and the installed exe).
    bridgePort: test && o["test-bridge-port"] ? Number(o["test-bridge-port"]) : 47612,
    clientExe: path.join(local, "Programs", "VIRULE", "virule-client.exe"),
    clientCmd: test && typeof o["test-client-cmd"] === "string" ? o["test-client-cmd"] : null,
    identityTimeoutMs: test && o["test-timeout-ms"] ? Number(o["test-timeout-ms"]) : 180000,
  };
}

// EACH MUTATING COMMAND RUNS ONLY AS ITS OWN WINDOWS USER (INSTRUCTIONS.md):
// the developer and the tester must be different machines' keys, and the
// throwaway test users keep the owner's own user out of it.
export const DEV_USER = "VIRULEQA-Dev";
export const TESTER_USER = "VIRULEQA-Tester";
function requireUser(s, expected) {
  if (String(s.user).toLowerCase() !== expected.toLowerCase()) {
    throw new Refusal(`this command runs only as the Windows user ${expected} (this is ${s.user})`);
  }
}
const utcNow = () => new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
const readJson = (f) => { try { return JSON.parse(fs.readFileSync(f, "utf8")); } catch { return null; } };
// The handoff folder is shared by the two Windows users: whoever creates it
// grants the local Users group modify on it (and on what it will hold).
function ensureShared(dir) {
  if (fs.existsSync(dir)) return;
  fs.mkdirSync(dir, { recursive: true });
  try {
    execFileSync("icacls.exe", [dir, "/grant", "*S-1-5-32-545:(OI)(CI)M"], { stdio: "ignore", windowsHide: true });
  } catch { /* the folder still works for this user */ }
}
function writeJson(f, obj) { ensureShared(path.dirname(f)); fs.writeFileSync(f, JSON.stringify(obj, null, 2) + "\n"); }

// ---- the machine identity (dev_machine.cred) ----
export function readCredential(securityDir) {
  const file = path.join(securityDir, "dev_machine.cred");
  if (!fs.existsSync(file)) throw new Refusal(`no machine identity at ${file}: start the VIRULE Client once as this Windows user first`);
  const c = readJson(file);
  if (!c || c.version !== 1 || !HEX32.test(c.install_id || "") || !HEX64.test(c.public_key || "") || typeof c.private_blob !== "string" || !c.private_blob) {
    throw new Refusal("dev_machine.cred is not a version 1 machine credential");
  }
  return { file, installId: c.install_id, publicKey: c.public_key };
}

/** The signing key, recovered with DPAPI as this user. Never printed or written. */
export function signingKey(securityDir) {
  const cred = readCredential(securityDir);
  const script =
    "$ErrorActionPreference='Stop';Add-Type -AssemblyName System.Security;" +
    "$c=Get-Content -Raw -LiteralPath $env:VIRULE_QA_SEED_CRED|ConvertFrom-Json;" +
    "$p=[Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($c.private_blob)," +
    "[Text.Encoding]::ASCII.GetBytes($c.install_id),[Security.Cryptography.DataProtectionScope]::CurrentUser);" +
    "[Console]::Out.Write([Convert]::ToBase64String($p));[Array]::Clear($p,0,$p.Length)";
  let out;
  try {
    out = execFileSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
      { env: { ...process.env, VIRULE_QA_SEED_CRED: cred.file }, stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
  } catch {
    throw new Refusal("the machine identity could not be unlocked as this Windows user (DPAPI); run the tool as the user who installed VIRULE");
  }
  const seed = Buffer.from(out.toString("ascii").trim(), "base64");
  out.fill(0);
  if (seed.length !== 32) { seed.fill(0); throw new Refusal("the machine identity did not unlock to a 32-byte key"); }
  const der = Buffer.concat([PKCS8_ED25519_PREFIX, seed]);
  seed.fill(0);
  const priv = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  der.fill(0);
  const pub = Buffer.from(createPublicKey(priv).export({ format: "jwk" }).x, "base64url").toString("hex");
  if (pub !== cred.publicKey) throw new Refusal("the unlocked key does not reproduce dev_machine.cred's public key");
  return { publicKey: pub, sign: (message) => edSign(null, Buffer.from(message, "utf8"), priv).toString("hex") };
}

// ---- the wire (exactly the pre-PQC bodies) ----
export const inviteMessage = (org, tester, ts) => `virule-qa-invite.v1|${org}|${tester}|${ts}`;
export const redeemMessage = (token, ts) => `virule-qa-redeem.v2|${token}|${ts}`;
export const credentialMessage = (c) => `virule-qa-tester.v2|${c.organization_id}|${c.tester_id}|${c.machine_key}|${c.bound_utc}`;

export function inviteBody(key, org, tester, organizationName, gameName, ts = utcNow()) {
  return { organization_id: org, tester_id: tester, organization_name: organizationName, game_name: gameName,
    developer_public_key: key.publicKey, timestamp: ts, developer_signature: key.sign(inviteMessage(org, tester, ts)) };
}
export function redeemBody(key, token, ts = utcNow()) {
  return { token, developer_public_key: key.publicKey, timestamp: ts, developer_signature: key.sign(redeemMessage(token, ts)) };
}
async function post(api, route, body) {
  const r = await fetch(api + route, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  let json = null;
  try { json = await r.json(); } catch { /* not json */ }
  return { status: r.status, body: json };
}

/** The legacy store, byte for byte as Client 0.9.35 wrote it (qa_credential.hpp save_impl). */
const jsonEscape = (s) => String(s).replace(/[\\"\u0000-\u001f]/g, (ch) =>
  ch === "\\" ? "\\\\" : ch === "\"" ? "\\\"" : ch === "\n" ? "\\n" : ch === "\r" ? "\\r" : ch === "\t" ? "\\t" :
  "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0"));
export function legacyStoreText(existingText, entry) {
  let kept = [];
  try {
    const j = JSON.parse(existingText || "");
    if (j && j.version === 1 && Array.isArray(j.credentials) && j.form === undefined) kept = j.credentials;
  } catch { /* none */ }
  kept = kept.filter((e) => e && !(e.organization_id === entry.organization_id && e.tester_id === entry.tester_id));
  kept.push(entry);
  return "{\"version\":1,\"credentials\":[" + kept.map((e) =>
    "{\"organization_id\":\"" + e.organization_id + "\",\"tester_id\":\"" + e.tester_id +
    "\",\"machine_key\":\"" + e.machine_key + "\",\"bound_utc\":\"" + e.bound_utc +
    "\",\"signature\":\"" + e.signature + "\",\"organization_name\":\"" + jsonEscape(e.organization_name || "") + "\"}").join(",") + "]}";
}

// ---- this user's VIRULE Client over its local bridge (a LOCAL control
// connection: no Origin). The bridge's `shutdown` is an intentional exit:
// the Client announces it, so VIRULE Service holds off instead of restoring.
function bridgeConnect(port, timeoutMs = 4000) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(port, "127.0.0.1", () => {
      sock.write([`GET /v1 HTTP/1.1`, `Host: 127.0.0.1:${port}`, "Upgrade: websocket", "Connection: Upgrade",
        `Sec-WebSocket-Key: ${randomBytes(16).toString("base64")}`, "Sec-WebSocket-Version: 13"].join("\r\n") + "\r\n\r\n");
    });
    let buf = Buffer.alloc(0), up = false;
    const queue = [], waiters = [];
    const timer = setTimeout(() => { sock.destroy(); reject(new Error("no upgrade")); }, timeoutMs);
    sock.on("error", (e) => { clearTimeout(timer); reject(e); });
    sock.on("close", () => { while (waiters.length) waiters.shift()(null); });
    sock.on("data", (c) => {
      buf = Buffer.concat([buf, c]);
      if (!up) {
        const at = buf.indexOf("\r\n\r\n");
        if (at === -1) return;
        if (!buf.subarray(0, at).toString().startsWith("HTTP/1.1 101")) { sock.destroy(); return reject(new Error("refused")); }
        up = true; buf = buf.subarray(at + 4); clearTimeout(timer);
        resolve({
          send: (text) => {
            const p = Buffer.from(text, "utf8"), m = randomBytes(4);
            const head = p.length < 126 ? Buffer.from([0x81, 0x80 | p.length]) : Buffer.from([0x81, 0x80 | 126, p.length >> 8, p.length & 255]);
            sock.write(Buffer.concat([head, m, Buffer.from(p.map((b, i) => b ^ m[i % 4]))]));
          },
          next: (ms = 4000) => new Promise((res) => {
            if (queue.length) return res(queue.shift());
            const t = setTimeout(() => res(null), ms);
            waiters.push((v) => { clearTimeout(t); res(v); });
          }),
          end: () => sock.destroy(),
        });
      }
      while (buf.length >= 2) {
        let len = buf[1] & 0x7f, off = 2;
        if (len === 126) { if (buf.length < 4) break; len = buf.readUInt16BE(2); off = 4; }
        if (buf.length < off + len) break;
        const op = buf[0] & 0x0f, text = buf.subarray(off, off + len).toString("utf8");
        buf = buf.subarray(off + len);
        if (op !== 1) continue;
        const w = waiters.shift();
        if (w) w(text); else queue.push(text);
      }
    });
  });
}
async function clientHello(port) {
  try { const c = await bridgeConnect(port, 3000); const h = await c.next(3000); c.end(); return h && h.includes('"virule_client":1') ? h : null; }
  catch { return null; }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function portOwner(port) {
  try {
    return execFileSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command",
      `$l=Get-NetTCPConnection -LocalPort ${port} -State Listen -ErrorAction SilentlyContinue|Select-Object -First 1;` +
      "if($l){$p=Get-CimInstance Win32_Process -Filter \"ProcessId=$($l.OwningProcess)\";if($p -and $p.ExecutablePath){$p.ExecutablePath}else{'(another Windows user)'}}"],
    { stdio: ["ignore", "pipe", "pipe"], windowsHide: true }).toString().trim();
  } catch { return ""; }
}
function clientRunningHere(s) {
  if (s.test) return false;
  try {
    const out = execFileSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command",
      "$s=(Get-Process -Id $PID).SessionId;@(Get-Process -Name virule-client -ErrorAction SilentlyContinue|Where-Object{$_.SessionId -eq $s}).Count"],
    { stdio: ["ignore", "pipe", "pipe"], windowsHide: true }).toString().trim();
    return Number(out) > 0;
  } catch { return false; }
}
/** Stop THIS user's Client through its bridge and confirm it is gone. */
async function stopOwnClient(s) {
  if (!s.test) {
    const owner = portOwner(s.bridgePort);
    if (owner && owner.toLowerCase() !== s.clientExe.toLowerCase()) {
      throw new Refusal(`port ${s.bridgePort} is held by ${owner}, not by this user's VIRULE Client: sign the other Windows users out first`);
    }
  }
  if (await clientHello(s.bridgePort)) {
    try { const c = await bridgeConnect(s.bridgePort); await c.next(3000); c.send('{"type":"shutdown"}'); await c.next(3000); c.end(); } catch { /* it may close at once */ }
  }
  for (let i = 0; i < 60; i++) {
    if (!(await clientHello(s.bridgePort)) && !clientRunningHere(s)) return;
    await sleep(500);
  }
  throw new Refusal("the VIRULE Client did not exit when asked; nothing was changed (sign out and back in as this user, then run this again)");
}
function startFreshClient(s) {
  const [cmd, args, cwd] = s.clientCmd ? [process.execPath, [s.clientCmd, s.security], path.dirname(s.clientCmd)]
    : [s.clientExe, [], path.dirname(s.clientExe)];
  if (!fs.existsSync(cmd) || (s.clientCmd && !fs.existsSync(s.clientCmd))) throw new Refusal(`the VIRULE Client is not installed for this user (${s.clientExe})`);
  spawn(cmd, args, { cwd, detached: true, stdio: "ignore", windowsHide: true }).unref();
}

// ---- local state checks ----
function sessionProcesses() {
  try {
    const out = execFileSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command",
      "$s=(Get-Process -Id $PID).SessionId;Get-Process -Name virule-client,ViruleService,virule,ViruleAdminHost -ErrorAction SilentlyContinue|" +
      "Where-Object{$_.SessionId -eq $s}|ForEach-Object{$_.ProcessName}"], { stdio: ["ignore", "pipe", "pipe"], windowsHide: true }).toString();
    return out.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  } catch { return []; }
}
function requireDesktopClosed(s) {
  if (s.test) return;
  const running = sessionProcesses().filter((n) => /^(virule|ViruleAdminHost)$/i.test(n));
  if (running.length) throw new Refusal("VIRULE Desktop is running as this user: close it first (it must not start before the seed)");
}
function recordNames(dir, re) { try { return fs.readdirSync(dir).filter((n) => re.test(n)); } catch { return []; } }
// THIS COMPUTER'S OWN ROLLOVER RECORDS, read field by field (never a
// substring match: the same file also records a refusal).
//   the Desktop's issuer record (v2_mvp qa_access_service.hpp record_rollover):
//     security\qa_rollover-issuer-<API host>.json
//     {"role":"issuer","public_key","mldsa_fpr","outcome":"enrolled"|"different_key_enrolled"}
//   the Client's tester record (client\qa_rollover[.staging].json, shared/qa_hybrid.hpp):
//     {"version":1,"role":"tester","ed25519","mldsa_fpr","outcome":"enrolled"|"different_key"|"closed"|"",...}
// ENROLLED (the status flags) is outcome "enrolled" for THIS key in THAT role.
// SETTLED (the seed's order guard) is any final outcome for this key: a key
// the service already holds a fingerprint for (409) will never convert a
// relationship made now either.
function issuerRecordFor(s, publicKey) {
  for (const n of recordNames(s.security, /^qa_rollover-issuer-.*\.json$/)) {
    const j = readJson(path.join(s.security, n));
    if (j && j.role === "issuer" && j.public_key === publicKey) return j;
  }
  return null;
}
function testerRecordFor(s, publicKey) {
  const dir = path.join(s.data, "client");
  for (const n of recordNames(dir, /^qa_rollover(\.staging)?\.json$/)) {
    const j = readJson(path.join(dir, n));
    if (j && j.role === "tester" && j.ed25519 === publicKey) return j;
  }
  return null;
}
export function issuerEnrolledHere(s, publicKey) { return issuerRecordFor(s, publicKey)?.outcome === "enrolled"; }
export function testerEnrolledHere(s, publicKey) { return testerRecordFor(s, publicKey)?.outcome === "enrolled"; }
function issuerSettledHere(s, publicKey) { return ["enrolled", "different_key_enrolled"].includes(issuerRecordFor(s, publicKey)?.outcome); }
function testerSettledHere(s, publicKey) { return ["enrolled", "different_key", "closed"].includes(testerRecordFor(s, publicKey)?.outcome); }
function storeSummary(file) {
  const j = readJson(file);
  if (!j || !Array.isArray(j.credentials)) return fs.existsSync(file) ? "unreadable" : "absent";
  return j.credentials.map((e) => `${e.organization_id}:${e.tester_id} key ${e.machine_key}${e.machine_mldsa_fpr ? " fpr " + e.machine_mldsa_fpr : ""} bound ${e.bound_utc}`);
}

// ---- commands ----
function status(s) {
  const cred = (() => { try { return readCredential(s.security); } catch (e) { return { error: e.message }; } })();
  const sidecar = readJson(path.join(s.security, "dev_machine_pq.cred"));
  const st = {
    windows_user: os.userInfo().username,
    time_utc: utcNow(),
    machine_public_key: cred.publicKey || null,
    machine_identity: cred.error || "present",
    mldsa_sidecar: sidecar ? (sidecar.ed25519_public_key === cred.publicKey ? "present (this key)" : "present (ANOTHER key)") : "absent",
    qa_tester_cred: storeSummary(path.join(s.security, "qa_tester.cred")),
    qa_tester_h1_cred: storeSummary(path.join(s.security, "qa_tester_h1.cred")),
    issuer_rollover_records: recordNames(s.security, /^qa_rollover-.*\.json$/).map((n) => ({ file: n, record: readJson(path.join(s.security, n)) })),
    tester_rollover_records: recordNames(path.join(s.data, "client"), /^qa_rollover(\.staging)?\.json$/).map((n) => ({ file: n, record: readJson(path.join(s.data, "client", n)) })),
    virule_processes_this_session: s.test ? [] : sessionProcesses(),
  };
  st.issuer_rollover_enrolled = !!cred.publicKey && issuerEnrolledHere(s, cred.publicKey);
  st.issuer_rollover_outcome = (cred.publicKey && issuerRecordFor(s, cred.publicKey)?.outcome) || "none";
  st.tester_rollover_enrolled = !!cred.publicKey && testerEnrolledHere(s, cred.publicKey);
  st.tester_rollover_outcome = (cred.publicKey && testerRecordFor(s, cred.publicKey)?.outcome) || "none";
  return st;
}

function desktopDb(s) {
  const file = path.join(s.data, "virule.db");
  if (!fs.existsSync(file)) throw new Refusal(`no Desktop database at ${file}: install and open VIRULE Desktop once as this user`);
  return file;
}
async function developerPick(s, o) {
  requireUser(s, DEV_USER);
  requireDesktopClosed(s);
  const { DatabaseSync } = await import("node:sqlite");
  const db = new DatabaseSync(desktopDb(s), { readOnly: true });
  try {
    const orgs = new Map(db.prepare("SELECT id, name, deleted FROM organizations").all().map((r) => [r.id, r]));
    const alive = (id) => !!id && orgs.has(id) && !orgs.get(id).deleted;
    const testingFor = (g) => {
      if (alive(g.qa_testing_for_org_id)) return g.qa_testing_for_org_id;
      for (const t of ["game_publishers:publisher_id", "game_developers:developer_id"]) {
        const [table, col] = t.split(":");
        for (const r of db.prepare(`SELECT ${col} AS id FROM ${table} WHERE game_id = ?1 ORDER BY position`).all(g.id)) if (alive(r.id)) return r.id;
      }
      return "";
    };
    const games = db.prepare("SELECT id, title, qa_testing_for_org_id FROM games WHERE deleted = 0").all()
      .map((g) => ({ title: g.title, organization_id: testingFor(g), organization_name: orgs.get(testingFor(g))?.name || "" }));
    const testers = db.prepare("SELECT id, full_name FROM qa_testers WHERE deleted = 0").all();
    if (o.list || !o.game || !o.tester) {
      return { games: games.map((g) => `${g.title}  (TESTING FOR: ${g.organization_name || "none"})`), testers: testers.map((t) => t.full_name),
        next: "developer-pick --game \"<title>\" --tester \"<full name>\"" };
    }
    const game = games.filter((g) => g.title === o.game);
    const tester = testers.filter((t) => t.full_name === o.tester);
    if (game.length !== 1) throw new Refusal(`exactly one game titled "${o.game}" is needed (found ${game.length})`);
    if (tester.length !== 1) throw new Refusal(`exactly one QA tester named "${o.tester}" is needed (found ${tester.length})`);
    if (!HEX32.test(game[0].organization_id)) throw new Refusal("that game has no TESTING FOR Organization (set one in the game's QA settings)");
    if (!HEX32.test(tester[0].id)) throw new Refusal("that tester's id is not 32 lowercase hex");
    const state = { organization_id: game[0].organization_id, organization_name: game[0].organization_name,
      tester_id: tester[0].id, game_name: game[0].title, picked_utc: utcNow() };
    writeJson(path.join(s.handoff, "seed-state.json"), state);
    return { picked: state };
  } finally { db.close(); }
}

// The Client creates a machine identity only in a FRESH process's startup
// check-in (a second `virule-client.exe` only wakes the running one and
// exits). So: stop this user's Client through its bridge (an announced
// intentional exit, so VIRULE Service holds off), set the identity aside,
// start a fresh Client, and wait until it has written the new identity.
async function developerResetIdentity(s) {
  requireUser(s, DEV_USER);
  requireDesktopClosed(s);
  const before = readCredential(s.security);
  await stopOwnClient(s);
  const stamp = utcNow().replace(/[-:]/g, "");
  const moved = [];
  for (const n of ["dev_machine.cred", "dev_machine_pq.cred", ...recordNames(s.security, /^qa_rollover-.*\.json$/)]) {
    const f = path.join(s.security, n);
    if (fs.existsSync(f)) { fs.renameSync(f, `${f}.pre-seed-${stamp}`); moved.push(n); }
  }
  writeJson(path.join(s.handoff, "developer-identity-reset.json"), { previous_public_key: before.publicKey, set_aside: moved, suffix: `.pre-seed-${stamp}`, time_utc: utcNow() });
  startFreshClient(s);
  const end = Date.now() + s.identityTimeoutMs;
  for (;;) {
    let now = null;
    try { now = readCredential(s.security); } catch { /* not yet */ }
    if (now && now.publicKey !== before.publicKey) {
      return { previous_public_key: before.publicKey, new_public_key: now.publicKey, set_aside: moved,
        next: "Do not start the Desktop. Run developer-invite now." };
    }
    if (Date.now() > end) {
      throw new Refusal("the fresh VIRULE Client did not create a new machine identity in time. Sign out, sign back in as " +
        `${DEV_USER} (that starts the Client fresh), wait one minute, then run: qa-seed status (it must show a new machine_public_key)`);
    }
    await sleep(1000);
  }
}

async function developerInvite(s, o) {
  requireUser(s, DEV_USER);
  requireDesktopClosed(s);
  const state = readJson(path.join(s.handoff, "seed-state.json")) || {};
  const org = o.org || state.organization_id, tester = o.tester || state.tester_id;
  if (!HEX32.test(org || "") || !HEX32.test(tester || "")) throw new Refusal("no picked game and tester (developer-pick) and no --org/--tester");
  const key = signingKey(s.security);
  if (issuerSettledHere(s, key.publicKey)) {
    throw new Refusal("this key has ALREADY made its issuer rollover here; a relationship created now would never convert (see INSTRUCTIONS: developer-reset-identity)");
  }
  const r = await post(s.api, "/v1/qa/invite", inviteBody(key, org, tester, o["organization-name"] || state.organization_name || "",
    o["game-name"] || state.game_name || ""));
  if (r.status !== 200 || !r.body?.url || !r.body.url.includes("#")) {
    throw new Refusal(`the invite was refused: ${r.status} ${JSON.stringify(r.body)}`);
  }
  const invite = { organization_id: org, tester_id: tester, organization_name: o["organization-name"] || state.organization_name || "",
    game_name: o["game-name"] || state.game_name || "", developer_public_key: key.publicKey, token: r.body.url.split("#")[1],
    expires_utc: r.body.expires_utc, issued_utc: utcNow(), form: "legacy (no hybrid_proof)" };
  writeJson(path.join(s.handoff, "invite.json"), invite);
  return { invited: { organization_id: org, tester_id: tester, developer_public_key: key.publicKey, expires_utc: invite.expires_utc },
    next: "Switch to the TESTER Windows user and run tester-redeem (within 24 hours)." };
}

async function testerRedeem(s, o) {
  requireUser(s, TESTER_USER);
  const invite = readJson(path.join(s.handoff, "invite.json"));
  if (!invite || typeof invite.token !== "string") throw new Refusal("no invite.json in the handoff folder (developer-invite first)");
  const key = signingKey(s.security);
  if (key.publicKey === invite.developer_public_key) throw new Refusal("this is the DEVELOPER's machine key: an issuer never redeems its own invite; use the tester Windows user");
  if (testerSettledHere(s, key.publicKey)) throw new Refusal("this key has ALREADY made its tester rollover here; a binding made now would never convert");
  const r = await post(s.api, "/v1/qa/redeem", redeemBody(key, invite.token));
  const b = r.body || {};
  if (r.status !== 200 || b.state !== "verified") throw new Refusal(`the redeem did not verify: ${r.status} ${JSON.stringify(b)}`);
  const c = b.credential || {};
  const entry = { organization_id: c.organization_id, tester_id: c.tester_id, machine_key: c.machine_key, bound_utc: c.bound_utc,
    signature: b.credential_signature, organization_name: b.organization_name || invite.organization_name || "" };
  if (entry.organization_id !== invite.organization_id || entry.tester_id !== invite.tester_id || entry.machine_key !== key.publicKey) {
    throw new Refusal("the credential does not name this relationship and this machine");
  }
  const okSig = HEX64.test(s.serviceKey) && /^[0-9a-f]{128}$/.test(entry.signature || "") && edVerify(null,
    Buffer.from(credentialMessage(entry), "utf8"),
    createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(s.serviceKey, "hex")]), format: "der", type: "spki" }),
    Buffer.from(entry.signature, "hex"));
  if (!okSig) throw new Refusal("the credential's service signature does not verify (not written)");
  const file = path.join(s.security, "qa_tester.cred");
  const existing = fs.existsSync(file) ? fs.readFileSync(file, "utf8") : "";
  const text = legacyStoreText(existing, entry);
  fs.mkdirSync(s.security, { recursive: true });
  fs.writeFileSync(file + ".tmp", text);
  fs.renameSync(file + ".tmp", file);
  writeJson(path.join(s.handoff, "redeem.json"), { organization_id: entry.organization_id, tester_id: entry.tester_id,
    tester_public_key: key.publicKey, bound_utc: entry.bound_utc, form: "legacy (no hybrid_proof)", time_utc: utcNow() });
  return { redeemed: { organization_id: entry.organization_id, tester_id: entry.tester_id, tester_public_key: key.publicKey, bound_utc: entry.bound_utc },
    wrote: file, next: "Now start the developer's VIRULE Desktop (issuer rollover), then restart this user's VIRULE Client (tester rollover)." };
}

// The QA build's wrapper log (<build>\.virule\logs\virule_wrapper.log),
// found under the shared build folder. Only its QA lines, and any long
// hex or base64url run (a signature, a key, a token) is redacted.
function collectWrapperLogs(root, dir) {
  const found = [];
  const walk = (d, depth) => {
    if (depth > 5) return;
    let entries = [];
    try { entries = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      const f = path.join(d, e.name);
      if (e.isDirectory()) walk(f, depth + 1);
      else if (e.name.toLowerCase() === "virule_wrapper.log" && /[\\/]\.virule[\\/]logs$/i.test(d)) found.push(f);
    }
  };
  walk(root, 0);
  let n = 0;
  const out = [];
  for (const f of found) {
    out.push(`== ${f}`);
    try {
      for (const line of fs.readFileSync(f, "utf8").split(/\r?\n/)) {
        if (!/\bQA\b|qa[_:]|policy|credential|hybrid|panel|tester/i.test(line)) continue;
        out.push(line.replace(/[A-Za-z0-9_\-+/=]{40,}/g, "<redacted>"));
        n++;
      }
    } catch { out.push("(unreadable)"); }
  }
  if (!found.length) out.push(`(no .virule\\logs\\virule_wrapper.log under ${root})`);
  fs.writeFileSync(path.join(dir, "wrapper-qa-lines.txt"), out.join("\n") + "\n");
  return n;
}

function collect(s, o) {
  const role = o.role === "developer" ? "developer" : o.role === "tester" ? "tester" : null;
  if (!role) throw new Refusal("collect needs --role developer or --role tester");
  ensureShared(s.handoff);
  ensureShared(path.join(s.handoff, "results"));
  const dir = path.join(s.handoff, "results", `${role}-${os.userInfo().username}-${utcNow().replace(/[-:]/g, "")}`);
  fs.mkdirSync(dir, { recursive: true });
  writeJson(path.join(dir, "status.json"), status(s));
  const grab = (file, re, name) => {
    try {
      const lines = fs.readFileSync(file, "utf8").split(/\r?\n/).filter((l) => re.test(l));
      fs.writeFileSync(path.join(dir, name), lines.join("\n") + "\n");
      return lines.length;
    } catch { return 0; }
  };
  const counts = {
    client_qa_lines: grab(path.join(s.data, "client", "logs", "virule-client.log"), /\bqa\b|qa:|rollover|qa_hybrid|credential|hybrid/i, "client-qa-lines.txt"),
    desktop_lines: grab(path.join(s.data, "logs", "admin_host.log"), /QA issuer rollover|dev machine|client_health|qa/i, "desktop-qa-lines.txt"),
    dev_machine_lines: grab(path.join(s.data, "logs", "dev_machine.log"), /./, "dev-machine-lines.txt"),
  };
  if (role === "tester") counts.wrapper_lines = collectWrapperLogs(o.build ? path.resolve(o.build) : "C:\\Users\\Public\\Documents\\VIRULE-QA-BUILD", dir);
  for (const n of ["seed-state.json", "invite.json", "redeem.json", "developer-identity-reset.json"]) {
    const j = readJson(path.join(s.handoff, n));
    if (j) { delete j.token; writeJson(path.join(dir, n), j); }
  }
  return { collected: dir, counts };
}

export async function run(argv) {
  const o = parse(argv);
  const cmd = o._[0];
  const s = settings(o);
  switch (cmd) {
    case "status": return status(s);
    case "developer-pick": return developerPick(s, o);
    case "developer-reset-identity": return developerResetIdentity(s);
    case "developer-invite": return developerInvite(s, o);
    case "tester-redeem": return testerRedeem(s, o);
    case "collect": return collect(s, o);
    default: throw new Refusal("usage: node qa_rollover_seed.mjs status|developer-pick|developer-reset-identity|developer-invite|tester-redeem|collect [options]");
  }
}

const isMain = (() => { try { return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url)); } catch { return false; } })();
if (isMain) {
  run(process.argv.slice(2)).then((r) => { console.log(JSON.stringify(r, null, 2)); process.exit(0); })
    .catch((e) => { console.error(e instanceof Refusal ? "REFUSED: " + e.message : "error: " + (e && e.stack || e)); process.exit(e instanceof Refusal ? 2 : 1); });
}
