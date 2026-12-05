// THE QA ROLLOVER SEED, TESTED WITHOUT ANY REAL INSTALLATION (owner item 4,
// 2026-12-04; tools/qa_rollover_seed.mjs). Runs here, on any machine:
//   - the REAL Worker code in process (VIRULE_BACKEND tools/local_worker.mjs,
//     node:sqlite, in-memory KV, throwaway service and hybrid keys from
//     tools/pqc_fixture.mjs), behind a loopback HTTP server;
//   - two SYNTHETIC machine identities in throwaway folders: dev_machine.cred
//     files made exactly like the product makes them (a random Ed25519 seed,
//     DPAPI as this Windows user with the install id as entropy), so the
//     tool's DPAPI unlock and signing run for real on throwaway keys. No real
//     credential, no real profile folder and no VIRULE process is touched.
// It drives the seed tool's CLI (--test-api and the test folders), then
// plays the updated Desktop and Client over the W4 wire contract only
// (POST /v1/qa/rollover, POST /v1/qa/credential) to prove that what the seed
// creates is exactly what the one-time rollover converts, and that ORDER
// matters: a relationship created after the issuer enrollment never converts.
//
//   node tools/qa_rollover_seed_test.mjs

import { execFile, execFileSync } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes, sign as nodeSign } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const SEED = path.join(here, "qa_rollover_seed.mjs");
const backend = path.resolve(here, "..", "..", "..", "VIRULE_BACKEND");
const { startLocalWorker } = await import(pathToFileURL(path.join(backend, "tools", "local_worker.mjs")).href);
const { makeHybridFixture } = await import(pathToFileURL(path.join(backend, "tools", "pqc_fixture.mjs")).href);
const seedLib = await import(pathToFileURL(SEED).href);

let pass = 0, fail = 0;
const check = (name, ok, extra) => {
  if (ok) { pass++; console.log("ok   " + name); } else { fail++; console.log("FAIL " + name + (extra !== undefined ? " :: " + JSON.stringify(extra) : "")); }
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const utc = () => new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
const hex32 = () => randomBytes(16).toString("hex");

// ---- the service, in process ----
const fx = await makeHybridFixture();
const quiet = console.error; console.error = () => {};
const local = await startLocalWorker({ hybridPublicKeys: fx.tableSource });
console.error = quiet;
Object.assign(local.env, fx.secrets("p"));
const HOST = "api.virule.app";
const server = http.createServer(async (req, res) => {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const body = Buffer.concat(chunks);
  const headers = new Headers();
  for (const [k, v] of Object.entries(req.headers)) if (typeof v === "string" && k !== "host") headers.set(k, v);
  const r = await local.worker.fetch(new Request(`https://${HOST}${req.url}`, { method: req.method, headers, body: body.length ? body : undefined }),
    local.env, {});
  res.writeHead(r.status, Object.fromEntries(r.headers));
  res.end(Buffer.from(await r.arrayBuffer()));
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const API = `http://127.0.0.1:${server.address().port}`;
const post = async (route, body) => {
  const r = await fetch(API + route, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  let j = null; try { j = await r.json(); } catch { /* none */ }
  return { status: r.status, body: j };
};

// ---- synthetic machines ----
const work = fs.mkdtempSync(path.join(os.tmpdir(), "virule-qa-seed-test-"));
const handoff = path.join(work, "handoff");
function protectWithDpapi(seed, installId) {
  const out = execFileSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command",
    "Add-Type -AssemblyName System.Security;$b=[Convert]::FromBase64String($env:T_SEED);" +
    "[Console]::Out.Write([Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Protect($b,[Text.Encoding]::ASCII.GetBytes($env:T_IID),'CurrentUser')))"],
    { env: { ...process.env, T_SEED: seed.toString("base64"), T_IID: installId }, stdio: ["ignore", "pipe", "pipe"] });
  return out.toString().trim();
}
async function machine(name) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const der = privateKey.export({ type: "pkcs8", format: "der" });
  const seed = der.subarray(der.length - 32);
  const spki = publicKey.export({ type: "spki", format: "der" });
  const pubHex = spki.subarray(spki.length - 32).toString("hex");
  const installId = hex32();
  const data = path.join(work, name, "VIRULE");
  const security = path.join(data, "security");
  fs.mkdirSync(security, { recursive: true });
  fs.writeFileSync(path.join(security, "dev_machine.cred"),
    JSON.stringify({ version: 1, install_id: installId, public_key: pubHex, private_blob: protectWithDpapi(seed, installId) }));
  const k = await crypto.subtle.generateKey({ name: "ML-DSA-65" }, true, ["sign", "verify"]);
  const mlPub = new Uint8Array(await crypto.subtle.exportKey("raw-public", k.publicKey));
  const fpr = createHash("sha256").update(mlPub).digest("hex");
  const both = async (message) => {
    const m = Buffer.from(message, "utf8");
    return { ed: nodeSign(null, m, privateKey).toString("hex"),
      ml: Buffer.from(await crypto.subtle.sign({ name: "ML-DSA-65" }, k.privateKey, m)).toString("base64url") };
  };
  return { name, pubHex, privateKey, installId, data, security, fpr, mlPubB64: Buffer.from(mlPub).toString("base64url"), both,
    hybridProof: async (legacy) => { const s = await both(`virule-dev-hybrid.h1|${fpr}|${legacy}`);
      return { mldsa65_public_key: Buffer.from(mlPub).toString("base64url"), ed25519_signature: s.ed, mldsa65_signature: s.ml }; },
    legacy: (m) => nodeSign(null, Buffer.from(m, "utf8"), privateKey).toString("hex") };
}
// The updated Desktop / Client over W4 only.
async function rollover(m, role) {
  const ts = utc();
  const s = await m.both(`virule-machine-rollover.h1|${HOST}|${m.pubHex}|${m.fpr}|${ts}|${role}`);
  return post("/v1/qa/rollover", { public_key: m.pubHex, mldsa65_public_key: m.mlPubB64, timestamp: ts,
    ed25519_signature: s.ed, mldsa65_signature: s.ml, role });
}
async function credential(m, org, tester) {
  const ts = utc();
  const msg = `virule-qa-credential.v1|${org}|${tester}|${ts}`;
  return post("/v1/qa/credential", { organization_id: org, tester_id: tester, developer_public_key: m.pubHex, timestamp: ts,
    developer_signature: m.legacy(msg), hybrid_proof: await m.hybridProof(msg) });
}
// ASYNC on purpose: the loopback service runs in THIS process, so a
// synchronous child would block the very event loop that answers it.
function seed(args, m, extra = []) {
  return new Promise((resolve) => {
    execFile(process.execPath, [SEED, ...args, `--test-api=${API}`, `--service-public-key=${local.env.EMBARGO_PUBLIC_KEY_HEX}`,
      `--security-dir=${m.security}`, `--data-dir=${m.data}`, `--handoff=${handoff}`, `--test-as-user=${m.user}`, ...extra], { windowsHide: true },
    (err, stdout, stderr) => resolve({ code: err ? err.code : 0, out: String(stdout || "") + String(stderr || "") }));
  });
}
// A minimal stand-in for a Client's local bridge on a random port: the
// WebSocket upgrade, the hello, and (optionally) exiting on `shutdown`.
async function fakeBridge({ exitOnShutdown }) {
  const sockets = new Set();
  let shutdowns = 0;
  const srv = net.createServer((sock) => {
    sockets.add(sock);
    sock.on("close", () => sockets.delete(sock));
    sock.on("error", () => {});
    let buf = Buffer.alloc(0), up = false;
    sock.on("data", (c) => {
      buf = Buffer.concat([buf, c]);
      if (!up) {
        const at = buf.indexOf("\r\n\r\n");
        if (at === -1) return;
        up = true; buf = buf.subarray(at + 4);
        sock.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
        const h = Buffer.from('{"virule_client":1,"v":1,"version":"0.9.36"}');
        sock.write(Buffer.concat([Buffer.from([0x81, h.length]), h]));
      }
      while (buf.length >= 6) {
        const len = buf[1] & 0x7f;
        if (buf.length < 6 + len) break;
        const m = buf.subarray(2, 6), body = Buffer.from(buf.subarray(6, 6 + len).map((b, i) => b ^ m[i % 4])).toString();
        buf = buf.subarray(6 + len);
        if (body.includes('"shutdown"')) {
          shutdowns++;
          if (exitOnShutdown) { srv.close(); for (const x of sockets) x.destroy(); }
        }
      }
    });
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  return { port: srv.address().port, get shutdowns() { return shutdowns; },
    listening: () => new Promise((r) => { const c = net.connect(srv.address()?.port || 1, "127.0.0.1", () => { c.destroy(); r(true); }); c.on("error", () => r(false)); }),
    close: () => { srv.close(); for (const x of sockets) x.destroy(); } };
}
const relationship = async (org, tester) => JSON.parse((await local.env.QA_ACCESS.get(`qarel1:${org}:${tester}`)) || "null");

try {
  const dev = { ...(await machine("developer")), user: "VIRULEQA-Dev" };
  const tst = { ...(await machine("tester")), user: "VIRULEQA-Tester" };
  const org = hex32(), tester = hex32();

  console.log("1. the tool's own unlock reproduces the credential (DPAPI as this user)");
  const k = seedLib.signingKey(dev.security);
  check("signingKey unlocks the synthetic dev_machine.cred and reproduces its public key", k.publicKey === dev.pubHex);
  check("its signature is the Ed25519 signature of that key", k.sign("x") === dev.legacy("x"));
  const bad = { ...(await machine("tampered")), user: "VIRULEQA-Dev" };
  const c = JSON.parse(fs.readFileSync(path.join(bad.security, "dev_machine.cred"), "utf8"));
  fs.writeFileSync(path.join(bad.security, "dev_machine.cred"), JSON.stringify({ ...c, install_id: hex32() }));
  let r = await seed(["developer-invite", `--org=${org}`, `--tester=${tester}`], bad);
  check("a credential whose install id is not the DPAPI entropy is refused (nothing sent)", r.code === 2 && /DPAPI/.test(r.out), r.out);
  fs.writeFileSync(path.join(bad.security, "dev_machine.cred"), JSON.stringify({ ...c, public_key: dev.pubHex }));
  r = await seed(["developer-invite", `--org=${org}`, `--tester=${tester}`], bad);
  check("a credential whose seed does not reproduce its public key is refused", r.code === 2 && /does not reproduce/.test(r.out), r.out);

  console.log("2. the test seams are test-only and the API is fixed");
  try { execFileSync(process.execPath, [SEED, "status", "--service-public-key=00"], { stdio: "pipe" }); check("a test option without --test-api is refused", false); }
  catch (e) { check("a test option without --test-api is refused", e.status === 2 && /test option/.test(String(e.stderr))); }
  try { execFileSync(process.execPath, [SEED, "status", "--api=https://api.virule.app"], { stdio: "pipe" }); check("--api is refused (staging only)", false); }
  catch (e) { check("--api is refused (staging only)", e.status === 2 && /staging only/.test(String(e.stderr))); }
  try { execFileSync(process.execPath, [SEED, "status", "--test-api=https://example.com"], { stdio: "pipe" }); check("a non-loopback --test-api is refused", false); }
  catch (e) { check("a non-loopback --test-api is refused", e.status === 2); }
  check("the staging defaults: the staging API and the staging service key",
    seedLib.STAGING_API === "https://virule-api-staging.heath-michaels9441.workers.dev" &&
    seedLib.STAGING_SERVICE_KEY === "13d5379c752210233590f308b6e4826f9ca5ee1bfeb489d8594b51c6641a5681");

  console.log("2b. each mutating command runs only as its own Windows user");
  for (const [cmd, as] of [["developer-invite", "VIRULEQA-Tester"], ["developer-pick", "VIRULEQA"], ["developer-reset-identity", "blank"],
    ["tester-redeem", "VIRULEQA-Dev"], ["tester-redeem", "virulEQA"]]) {
    r = await seed([cmd, `--org=${org}`, `--tester=${tester}`], { ...dev, user: as });
    check(`${cmd} as "${as}" is refused (nothing changed)`, r.code === 2 && /runs only as the Windows user/.test(r.out), r.out);
  }
  r = await seed(["status"], { ...tst, user: "anyone" });
  check("status (read-only) runs as any user", r.code === 0, r.out);
  check("no relationship was created by the refused commands", (await relationship(org, tester)) === null);

  console.log("3. developer-invite: the pre-PQC legacy invite");
  // The Desktop's issuer record, byte for byte its writer's shape
  // (v2_mvp qa_access_service.hpp record_rollover), and the Client's tester
  // record (shared/qa_hybrid.hpp): the status flags require THIS key, THAT
  // role and outcome "enrolled"; a 409 record is not an enrollment.
  const issuerFile = path.join(dev.security, "qa_rollover-issuer-virule-api-staging.heath-michaels9441.workers.dev.json");
  const issuerRecord = (outcome, extra = {}) => fs.writeFileSync(issuerFile,
    `{"role":"issuer","public_key":"${extra.key || dev.pubHex}","mldsa_fpr":"${"c".repeat(64)}","outcome":"${outcome}"}`);
  const statusOf = async (m) => { const x = await seed(["status"], m); return x.code === 0 ? JSON.parse(x.out) : {}; };
  issuerRecord("enrolled");
  let st0 = await statusOf(dev);
  check("status: an issuer record for this key with outcome enrolled reads issuer_rollover_enrolled true",
    st0.issuer_rollover_enrolled === true && st0.issuer_rollover_outcome === "enrolled", st0.issuer_rollover_outcome);
  r = await seed(["developer-invite", `--org=${org}`, `--tester=${tester}`], dev);
  check("refused while this computer's record shows the key already enrolled as issuer (ORDER)", r.code === 2 && /ALREADY/.test(r.out), r.out);
  issuerRecord("different_key_enrolled");
  st0 = await statusOf(dev);
  check("status: the Desktop's 409 record (different_key_enrolled) is NOT an enrollment",
    st0.issuer_rollover_enrolled === false && st0.issuer_rollover_outcome === "different_key_enrolled", st0.issuer_rollover_outcome);
  r = await seed(["developer-invite", `--org=${org}`, `--tester=${tester}`], dev);
  check("...but the seed is still refused (that key will never convert a relationship made now)", r.code === 2 && /ALREADY/.test(r.out), r.out);
  issuerRecord("enrolled", { key: "d".repeat(64) });
  st0 = await statusOf(dev);
  check("status: an issuer record for ANOTHER key is not this key's enrollment", st0.issuer_rollover_enrolled === false && st0.issuer_rollover_outcome === "none");
  fs.writeFileSync(issuerFile, `{"public_key":"${dev.pubHex}","mldsa_fpr":"${"c".repeat(64)}","outcome":"enrolled"}`);
  st0 = await statusOf(dev);
  check("status: a record without the issuer role is not read", st0.issuer_rollover_enrolled === false);
  fs.rmSync(issuerFile);
  const testerDir = path.join(tst.data, "client");
  fs.mkdirSync(testerDir, { recursive: true });
  const testerRecord = (outcome) => fs.writeFileSync(path.join(testerDir, "qa_rollover.staging.json"),
    `{"version":1,"role":"tester","ed25519":"${tst.pubHex}","mldsa_fpr":"${"e".repeat(64)}","outcome":"${outcome}","failures":0,"next_attempt":0}`);
  testerRecord("enrolled");
  st0 = await statusOf(tst);
  check("status: the Client's tester record with outcome enrolled reads tester_rollover_enrolled true", st0.tester_rollover_enrolled === true, st0.tester_rollover_outcome);
  testerRecord("different_key");
  st0 = await statusOf(tst);
  check("status: the Client's different_key record is NOT an enrollment", st0.tester_rollover_enrolled === false && st0.tester_rollover_outcome === "different_key", st0.tester_rollover_outcome);
  fs.rmSync(path.join(testerDir, "qa_rollover.staging.json"));
  r = await seed(["developer-invite", `--org=${org}`, `--tester=${tester}`, "--organization-name=QA Seed Org", "--game-name=QA Seed Game"], dev);
  check("developer-invite succeeds", r.code === 0, r.out);
  let rel = await relationship(org, tester);
  // Legacy = no issuer fingerprint (the record keeps the pre-PQC shape: the
  // field absent or empty).
  check("the relationship is LEGACY, pinned to the developer's key (no issuer fingerprint)",
    !!rel && rel.issuer_key === dev.pubHex && !rel.issuer_mldsa_fpr && rel.state === "pending", rel);
  const invite = JSON.parse(fs.readFileSync(path.join(handoff, "invite.json"), "utf8"));
  check("the handoff carries the token and the ids", invite.organization_id === org && invite.tester_id === tester && /^[A-Za-z0-9_-]{32}$/.test(invite.token));

  console.log("4. tester-redeem: the pre-PQC legacy redeem and Client 0.9.35's store");
  r = await seed(["tester-redeem"], { ...dev, user: "VIRULEQA-Tester" });
  check("the developer's own key is refused (an issuer never redeems its invite)", r.code === 2 && /DEVELOPER/.test(r.out), r.out);
  r = await seed(["tester-redeem"], tst);
  check("tester-redeem succeeds", r.code === 0, r.out);
  rel = await relationship(org, tester);
  check("the binding is LEGACY on the tester's key (no binding fingerprint), approved",
    !!rel && rel.state === "approved" && rel.bound_key === tst.pubHex && !rel.bound_mldsa_fpr, rel);
  const store = fs.readFileSync(path.join(tst.security, "qa_tester.cred"), "utf8");
  const j = JSON.parse(store);
  const e = j.credentials?.[0] || {};
  check("qa_tester.cred is the legacy store: version 1, no form, one entry for this relationship and machine",
    j.version === 1 && j.form === undefined && j.credentials.length === 1 && e.organization_id === org && e.tester_id === tester &&
    e.machine_key === tst.pubHex && /^[0-9a-f]{128}$/.test(e.signature) && e.organization_name === "QA Seed Org");
  check("...byte for byte the shape Client 0.9.35 wrote (key order, no spaces)", store === seedLib.legacyStoreText("", e));
  check("...and a second seed of the same relationship replaces its entry, keeping others",
    JSON.parse(seedLib.legacyStoreText(seedLib.legacyStoreText(store, { ...e, organization_id: hex32() }), e)).credentials.length === 2);
  check("no hybrid store was written", !fs.existsSync(path.join(tst.security, "qa_tester_h1.cred")));

  console.log("5. what the seed made is what the one-time rollover converts (W4)");
  let cr = await credential(tst, org, tester);
  check("before any enrollment: no hybrid credential (403)", cr.status === 403, cr);
  await sleep(1100); // the rollover converts only what existed STRICTLY before its second
  let ro = await rollover(dev, "issuer");
  check("the Desktop's issuer rollover enrolls (200)", ro.status === 200 && ro.body?.enrolled === true && ro.body?.mldsa_fpr === dev.fpr, ro);
  cr = await credential(tst, org, tester);
  check("issuer converted, binding not yet: still no hybrid credential (403)", cr.status === 403, cr);
  ro = await rollover(tst, "tester");
  check("the Client's tester rollover enrolls (200)", ro.status === 200 && ro.body?.enrolled === true && ro.body?.mldsa_fpr === tst.fpr, ro);
  cr = await credential(tst, org, tester);
  check("both converted: POST /v1/qa/credential issues the hybrid credential (200, vh1, this fingerprint)",
    cr.status === 200 && String(cr.body?.credential_signature || "").startsWith("vh1.") &&
    JSON.stringify(cr.body).includes(tst.fpr), cr.status);
  ro = await rollover(dev, "issuer");
  check("the issuer rollover again is idempotent (200, same fingerprint)", ro.status === 200 && ro.body?.mldsa_fpr === dev.fpr, ro);

  console.log("6. ORDER: a relationship created AFTER the issuer enrollment never converts");
  const org2 = hex32(), tester2 = hex32();
  const tst2 = { ...(await machine("tester2")), user: "VIRULEQA-Tester" };
  fs.rmSync(handoff, { recursive: true, force: true });
  r = await seed(["developer-invite", `--org=${org2}`, `--tester=${tester2}`], dev);
  check("the late invite is still created (legacy)", r.code === 0, r.out);
  r = await seed(["tester-redeem"], tst2);
  check("and redeemed (legacy)", r.code === 0, r.out);
  await sleep(1100);
  ro = await rollover(tst2, "tester");
  check("its tester enrolls", ro.status === 200, ro);
  cr = await credential(tst2, org2, tester2);
  check("but the issuer pin stays legacy: no hybrid credential (403)", cr.status === 403, cr);

  console.log("7. status and collect print public material only");
  r = await seed(["status"], tst);
  check("status names the public key and both stores", r.code === 0 && r.out.includes(tst.pubHex) && r.out.includes("qa_tester_cred"), r.out);
  const build = path.join(work, "qa-build", "Seed Game");
  fs.mkdirSync(path.join(build, ".virule", "logs"), { recursive: true });
  const sig = "vh1.s-qa-1." + "A".repeat(86) + "." + "B".repeat(120);
  fs.writeFileSync(path.join(build, ".virule", "logs", "virule_wrapper.log"),
    `2026-12-04T10:00:00Z QA: local tester credentials: 1; baked roster entries: 1\n2026-12-04T10:00:01Z unrelated line\n` +
    `2026-12-04T10:00:02Z QA policy answer: allowed signature=${sig}\n`);
  r = await seed(["collect", "--role", "tester"], tst, [`--build=${path.join(work, "qa-build")}`]);
  const collected = r.code === 0 ? JSON.parse(r.out).collected : "";
  const files = collected ? fs.readdirSync(collected) : [];
  const all = files.map((f) => fs.readFileSync(path.join(collected, f), "utf8")).join("\n");
  check("collect writes the results folder without the invite token", r.code === 0 && files.includes("status.json") && !all.includes(invite.token), files);
  const devCred = JSON.parse(fs.readFileSync(path.join(dev.security, "dev_machine.cred"), "utf8"));
  check("no output carries a protected blob", !all.includes(devCred.private_blob));
  const wrapperLines = files.includes("wrapper-qa-lines.txt") ? fs.readFileSync(path.join(collected, "wrapper-qa-lines.txt"), "utf8") : "";
  check("collect --role tester gathers the QA build's wrapper log: its QA lines only, signatures redacted",
    wrapperLines.includes("QA: local tester credentials: 1") && wrapperLines.includes("<redacted>") &&
    !wrapperLines.includes("unrelated line") && !wrapperLines.includes("A".repeat(86)), wrapperLines);

  console.log("8. developer-pick reads the Desktop database read-only; developer-reset-identity sets the identity aside");
  {
    const pick = { ...(await machine("picker")), user: "VIRULEQA-Dev" };
    const { DatabaseSync } = await import("node:sqlite");
    const dbFile = path.join(pick.data, "virule.db");
    const db = new DatabaseSync(dbFile);
    // The columns the tool reads, as v2_mvp src/core/app_db.cpp defines them.
    db.exec(`CREATE TABLE organizations (id TEXT PRIMARY KEY, name TEXT NOT NULL, deleted INTEGER NOT NULL DEFAULT 0);
      CREATE TABLE games (id TEXT PRIMARY KEY, title TEXT, deleted INTEGER NOT NULL DEFAULT 0, qa_testing_for_org_id TEXT NOT NULL DEFAULT '');
      CREATE TABLE game_publishers (game_id TEXT, publisher_id TEXT, position INTEGER);
      CREATE TABLE game_developers (game_id TEXT, developer_id TEXT, position INTEGER);
      CREATE TABLE qa_testers (id TEXT PRIMARY KEY, full_name TEXT NOT NULL DEFAULT '', deleted INTEGER NOT NULL DEFAULT 0);`);
    const orgPub = hex32(), orgDev = hex32(), orgGone = hex32(), g1 = hex32(), g2 = hex32(), t1 = hex32();
    const ins = (sql, ...a) => db.prepare(sql).run(...a);
    ins("INSERT INTO organizations VALUES (?1, 'Pub Org', 0)", orgPub);
    ins("INSERT INTO organizations VALUES (?1, 'Dev Org', 0)", orgDev);
    ins("INSERT INTO organizations VALUES (?1, 'Gone Org', 1)", orgGone);
    ins("INSERT INTO games VALUES (?1, 'Auto Game', 0, ?2)", g1, orgGone);   // explicit choice deleted: AUTO
    ins("INSERT INTO game_publishers VALUES (?1, ?2, 0)", g1, orgPub);
    ins("INSERT INTO game_developers VALUES (?1, ?2, 0)", g1, orgDev);
    ins("INSERT INTO games VALUES (?1, 'Dev Game', 0, '')", g2);
    ins("INSERT INTO game_developers VALUES (?1, ?2, 0)", g2, orgDev);
    ins("INSERT INTO qa_testers VALUES (?1, 'Seed Tester', 0)", t1);
    db.close();
    const before = fs.readFileSync(dbFile);
    fs.rmSync(handoff, { recursive: true, force: true });
    r = await seed(["developer-pick", "--list"], pick);
    check("--list names the games with their TESTING FOR and the testers",
      r.code === 0 && r.out.includes("Auto Game  (TESTING FOR: Pub Org)") && r.out.includes("Dev Game  (TESTING FOR: Dev Org)") && r.out.includes("Seed Tester"), r.out);
    r = await seed(["developer-pick", "--game", "Auto Game", "--tester", "Seed Tester"], pick);
    const st = JSON.parse(fs.readFileSync(path.join(handoff, "seed-state.json"), "utf8"));
    check("a deleted explicit TESTING FOR falls back to the first Publisher (the Desktop's rule)",
      r.code === 0 && st.organization_id === orgPub && st.tester_id === t1 && st.game_name === "Auto Game" && st.organization_name === "Pub Org", st);
    r = await seed(["developer-pick", "--game", "Dev Game", "--tester", "Seed Tester"], pick);
    check("no Publisher: the first Developer", r.code === 0 && JSON.parse(fs.readFileSync(path.join(handoff, "seed-state.json"), "utf8")).organization_id === orgDev);
    r = await seed(["developer-pick", "--game", "No Such Game", "--tester", "Seed Tester"], pick);
    check("an unknown game is refused", r.code === 2, r.out);
    check("the Desktop database is unchanged (read-only)", fs.readFileSync(dbFile).equals(before));
    fs.writeFileSync(path.join(pick.security, "dev_machine_pq.cred"), "{}");
    fs.writeFileSync(path.join(pick.security, "qa_rollover-issuer-example.json"), "{}");
    // A stand-in for this user's Client: a bridge that answers hello and
    // EXITS on shutdown, and a "fresh Client" that writes a new identity.
    const bridge = await fakeBridge({ exitOnShutdown: true });
    const freshClient = path.join(work, "fresh_client.mjs");
    fs.writeFileSync(freshClient, `import fs from "node:fs"; import path from "node:path"; import crypto from "node:crypto";
setTimeout(() => fs.writeFileSync(path.join(process.argv[2], "dev_machine.cred"), JSON.stringify({ version: 1,
  install_id: crypto.randomBytes(16).toString("hex"), public_key: crypto.randomBytes(32).toString("hex"), private_blob: "AQID" })), 1500);`);
    r = await seed(["developer-reset-identity"], pick, [`--test-bridge-port=${bridge.port}`, `--test-client-cmd=${freshClient}`, "--test-timeout-ms=20000"]);
    const out = r.code === 0 ? JSON.parse(r.out) : {};
    const left = fs.readdirSync(pick.security);
    check("reset asks the running Client to shut down through its bridge, and it is gone", bridge.shutdowns === 1 && !(await bridge.listening()), bridge.shutdowns);
    check("reset sets dev_machine.cred, its sidecar and the issuer record aside (renamed, not deleted)",
      r.code === 0 && !left.includes("dev_machine_pq.cred") && !left.includes("qa_rollover-issuer-example.json") &&
      left.filter((n) => /\.pre-seed-\d{8}T\d{6}Z$/.test(n)).length === 3, left);
    check("...starts a FRESH Client and waits until it wrote a NEW identity",
      r.code === 0 && left.includes("dev_machine.cred") && /^[0-9a-f]{64}$/.test(out.new_public_key || "") && out.new_public_key !== pick.pubHex, r.out);
    const reset = JSON.parse(fs.readFileSync(path.join(handoff, "developer-identity-reset.json"), "utf8"));
    check("...and records the previous PUBLIC key only", reset.previous_public_key === pick.pubHex && !JSON.stringify(reset).includes("private"));

    const stubborn = await fakeBridge({ exitOnShutdown: false });
    const keep = { ...(await machine("picker2")), user: "VIRULEQA-Dev" };
    r = await seed(["developer-reset-identity"], keep, [`--test-bridge-port=${stubborn.port}`, `--test-client-cmd=${freshClient}`, "--test-timeout-ms=20000"]);
    check("a Client that does not exit: refused, and the identity is NOT touched",
      r.code === 2 && /did not exit/.test(r.out) && fs.existsSync(path.join(keep.security, "dev_machine.cred")), r.out);
    stubborn.close();
    const idle = path.join(work, "idle_client.mjs");
    fs.writeFileSync(idle, "setTimeout(() => {}, 10);");
    const quiet = await fakeBridge({ exitOnShutdown: true });
    r = await seed(["developer-reset-identity"], keep, [`--test-bridge-port=${quiet.port}`, `--test-client-cmd=${idle}`, "--test-timeout-ms=3000"]);
    check("a fresh Client that never writes an identity: refused with the sign-out fallback",
      r.code === 2 && /did not create a new machine identity in time/.test(r.out) && /Sign out/.test(r.out), r.out);
  }
} finally {
  server.close();
  try { local.cleanup(); } catch { /* best effort */ }
  fs.rmSync(work, { recursive: true, force: true });
}
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
