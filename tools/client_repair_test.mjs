// THE DESKTOP'S CLIENT REPAIR, LIVE ON STAGING (owner item 1, 2026-12-04;
// v2_mvp src/admin_host/admin_host.cpp client_health::repair_client).
//
// With a STAGING VIRULE Desktop installed and the VIRULE Client missing, the
// Desktop host's client monitor (first tick ~120 s after start) fetches the
// LIVE signed Client manifest, verifies it under its own staging key table
// and its serial record (security\manifest_serial-<hash>.json), downloads
// the Client, checks size and SHA-256, places it, writes the Apps & Features
// entry (HKCU\...\Uninstall\ViruleClient) and starts it. This harness proves
// each of those on a real staging install.
//
// WHERE IT RUNS: ONLY in a dedicated Windows TEST USER on the Windows 11
// staging QA laptop, whose own staging Client and Desktop are installed
// (Run-QaLaptopTests.ps1 installs them through the staging Setup and the
// Client, the way the staging lane does). It is NOT sandboxed: the repair is
// the Desktop's real managed-install path. Guards, all required:
//   --qa-test-user              (the runner passes it after its own checks)
//   the installed Client AND the installed Desktop host are STAGING builds
//   (each binary names the staging API host; a production build cannot)
//   no uninstall intent latched for this user
//
// What it changes, and puts back exactly: the Client is asked to exit, its
// exe is renamed beside itself and the ARP entry is exported then deleted;
// at the end the Desktop is closed, the Client exits, and the ORIGINAL exe
// and ARP entry are restored byte for byte, then the Client is started again.
// The Desktop's serial record is left as the repair wrote it (a newer
// record is the product's own state; the previous file is kept in the
// results folder).
//
// Run (from the bundle's virule-client folder):
//   node tools/client_repair_test.mjs --qa-test-user --results=<folder>
//   node tools/client_repair_test.mjs --qa-test-user --install-desktop   (install step only)

import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SIGNER = path.resolve(repo, "..", "v2_mvp", "helpers", "hybrid_sign.mjs");
const STAGING_API_HOST = "virule-api-staging.heath-michaels9441.workers.dev";
const LIVE_MANIFEST_URL = "https://github.com/getvirule/virule-staging-releases/releases/download/client-staging/manifest.json";
const ARP_KEY = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\ViruleClient";
const LATCH_KEY = "HKCU\\Software\\VIRULE\\Lifecycle";
const PORT = 47612;
const QA_USER = "VIRULEQA";   // the dedicated throwaway Windows user (INSTRUCTIONS.md)

const LOCAL = process.env.LOCALAPPDATA || "";
const INSTALL = path.join(LOCAL, "Programs", "VIRULE");
const CLIENT = path.join(INSTALL, "virule-client.exe");
const BACKUP = path.join(INSTALL, "virule-client.exe.qa-repair-backup");
const DESKTOP = path.join(INSTALL, "Admin", "virule.exe");
const HOST = path.join(INSTALL, "Admin", ".resources", "admin", "ViruleAdminHost.exe");
const DATA = path.join(LOCAL, "VIRULE");
const SECURITY = path.join(DATA, "security");
const HOST_LOG = path.join(DATA, "logs", "admin_host.log");

const arg = (name) => { const a = process.argv.find((x) => x.startsWith(`--${name}=`)); return a ? a.slice(name.length + 3) : null; };
const has = (name) => process.argv.includes(`--${name}`);
const RESULTS = path.resolve(arg("results") || path.join(os.tmpdir(), `virule-client-repair-${Date.now()}`));
fs.mkdirSync(RESULTS, { recursive: true });
const LOG_FILE = path.join(RESULTS, "client_repair_test.log");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function say(line) { console.log(line); fs.appendFileSync(LOG_FILE, line + "\n"); }
let pass = 0, fail = 0;
function check(name, ok, detail = "") {
  if (ok) { pass++; say(`  ok    ${name}`); } else { fail++; say(`  FAIL  ${name}${detail ? "  (" + detail + ")" : ""}`); }
}

// ---- small helpers ----
function reg(args) {
  try { return { ok: true, out: execFileSync("reg.exe", args, { stdio: ["ignore", "pipe", "pipe"] }).toString() }; }
  catch (e) { return { ok: false, out: String(e.stdout || "") + String(e.stderr || "") }; }
}
function ps(script) {
  return execFileSync("powershell.exe", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
    { stdio: ["ignore", "pipe", "pipe"] }).toString();
}
const sha256File = (f) => crypto.createHash("sha256").update(fs.readFileSync(f)).digest("hex");
function binaryNames(file, text) {
  const b = fs.readFileSync(file);
  return b.includes(Buffer.from(text, "latin1")) || b.includes(Buffer.from(text, "utf16le"));
}
function readFrom(file, mark) {
  try { const b = fs.readFileSync(file); return b.slice(Math.min(mark, b.length)).toString("utf8"); } catch { return ""; }
}
const sizeOf = (file) => { try { return fs.statSync(file).size; } catch { return 0; } };

// ---- the local bridge (a LOCAL control connection: no Origin) ----
function wsKey() { return crypto.randomBytes(16).toString("base64"); }
function mask(text) {
  const p = Buffer.from(text, "utf8");
  const m = crypto.randomBytes(4);
  let head;
  if (p.length < 126) head = Buffer.from([0x81, 0x80 | p.length]);
  else { head = Buffer.alloc(4); head[0] = 0x81; head[1] = 0x80 | 126; head.writeUInt16BE(p.length, 2); }
  const body = Buffer.alloc(p.length);
  for (let i = 0; i < p.length; i++) body[i] = p[i] ^ m[i % 4];
  return Buffer.concat([head, m, body]);
}
function connect(timeoutMs = 4000) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(PORT, "127.0.0.1", () => {
      sock.write([`GET /v1 HTTP/1.1`, `Host: 127.0.0.1:${PORT}`, "Upgrade: websocket", "Connection: Upgrade",
        `Sec-WebSocket-Key: ${wsKey()}`, "Sec-WebSocket-Version: 13"].join("\r\n") + "\r\n\r\n");
    });
    let buf = Buffer.alloc(0), up = false;
    const queue = [], waiters = [];
    const timer = setTimeout(() => { sock.destroy(); reject(new Error("no upgrade")); }, timeoutMs);
    sock.on("error", (e) => { clearTimeout(timer); reject(e); });
    sock.on("data", (c) => {
      buf = Buffer.concat([buf, c]);
      if (!up) {
        const at = buf.indexOf("\r\n\r\n");
        if (at === -1) return;
        if (!buf.slice(0, at).toString().startsWith("HTTP/1.1 101")) { sock.destroy(); return reject(new Error("refused")); }
        up = true; buf = buf.slice(at + 4); clearTimeout(timer);
        resolve({
          send: (t) => sock.write(mask(t)),
          next: (ms = 5000) => new Promise((res) => {
            if (queue.length) return res(queue.shift());
            const t = setTimeout(() => res(null), ms);
            waiters.push((m) => { clearTimeout(t); res(m); });
          }),
          end: () => sock.destroy(),
        });
      }
      for (;;) {
        if (buf.length < 2) break;
        let len = buf[1] & 0x7f, off = 2;
        if (len === 126) { if (buf.length < 4) break; len = buf.readUInt16BE(2); off = 4; }
        else if (len === 127) { if (buf.length < 10) break; len = Number(buf.readBigUInt64BE(2)); off = 10; }
        if (buf.length < off + len) break;
        const text = buf.slice(off, off + len).toString("utf8");
        const op = buf[0] & 0x0f;
        buf = buf.slice(off + len);
        if (op !== 1) continue;
        const w = waiters.shift();
        if (w) w(text); else queue.push(text);
      }
    });
  });
}
async function hello() {
  try { const c = await connect(); const h = await c.next(3000); c.end(); return h; } catch { return null; }
}
async function shutdownClient() {
  for (let i = 0; i < 10; i++) {
    const h = await hello();
    if (!h) return true;
    try { const c = await connect(); await c.next(2000); c.send('{"type":"shutdown"}'); await c.next(2000); c.end(); } catch { /* gone */ }
    await sleep(1000);
  }
  return !(await hello());
}
async function waitHello(ms) {
  const end = Date.now() + ms;
  for (;;) { const h = await hello(); if (h && h.includes('"virule_client":1')) return h; if (Date.now() > end) return null; await sleep(1000); }
}
function processesUnder(dir) {
  const out = ps(`Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.ToLower().StartsWith('${dir.toLowerCase().replace(/'/g, "''")}') } | ForEach-Object { '{0}|{1}' -f $_.ProcessId, $_.ExecutablePath }`);
  return out.split(/\r?\n/).filter(Boolean).map((l) => { const [pid, exe] = l.split("|"); return { pid: Number(pid), exe }; });
}
function closeDesktop() {
  // WM_CLOSE to the Desktop host's top-level windows (its own close path),
  // then wait; a host still running after 45 s is stopped.
  const dir = path.join(INSTALL, "Admin").toLowerCase().replace(/'/g, "''");
  ps(`$sig = '[DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc f, System.IntPtr l);
[DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(System.IntPtr h, out uint p);
[DllImport("user32.dll")] public static extern bool PostMessageW(System.IntPtr h, uint m, System.IntPtr w, System.IntPtr l);
[DllImport("user32.dll")] public static extern bool IsWindowVisible(System.IntPtr h);
public delegate bool EnumProc(System.IntPtr h, System.IntPtr l);'
$u = Add-Type -MemberDefinition $sig -Name W -Namespace QaRepair -PassThru
$pids = @(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.ToLower().StartsWith('${dir}') } | ForEach-Object { [uint32]$_.ProcessId })
$cb = [QaRepair.W+EnumProc]{ param($h, $l) $p = [uint32]0; [void][QaRepair.W]::GetWindowThreadProcessId($h, [ref]$p); if ($pids -contains $p -and [QaRepair.W]::IsWindowVisible($h)) { [void][QaRepair.W]::PostMessageW($h, 0x0010, [System.IntPtr]::Zero, [System.IntPtr]::Zero) }; return $true }
[void][QaRepair.W]::EnumWindows($cb, [System.IntPtr]::Zero)`);
}

// ---- the install step (the staging Client installs the staging Desktop) ----
// A LOCAL admin_install (the Desktop's own Settings Update path; it records
// no capability). Its admin_result is pushed to PAGES only, so completion is
// read from the install itself: the managed Desktop and its atomic install
// metadata (Admin\installed-release.json). A fresh install launches the
// Desktop; it is closed again so the repair test starts from a closed one.
async function installDesktop() {
  say("INSTALL: the staging Client installs the live staging Desktop (local admin_install)");
  const h = await waitHello(10 * 60 * 1000);   // the staging Setup may still be downloading
  if (!h) { say("  the staging Client is not answering on 47612; run the staging Setup first"); return false; }
  if (!binaryNames(CLIENT, STAGING_API_HOST)) { say("  REFUSED: the installed Client is not a STAGING build"); return false; }
  const meta = path.join(INSTALL, "Admin", "installed-release.json");
  if (fs.existsSync(DESKTOP) && fs.existsSync(meta)) { say("  the Desktop is already installed"); }
  else {
    const c = await connect();
    await c.next(2000);
    c.send('{"type":"admin_install"}');
    const started = await c.next(10000);
    c.end();
    say("  answer: " + started);
    if (!started || !started.includes("admin_install_started")) return false;
    const end = Date.now() + 20 * 60 * 1000;
    while (Date.now() < end && !(fs.existsSync(DESKTOP) && fs.existsSync(meta))) await sleep(5000);
    if (!(fs.existsSync(DESKTOP) && fs.existsSync(meta))) { say("  the Desktop did not appear within 20 minutes (see the Client log)"); return false; }
    say("  installed: " + fs.readFileSync(meta, "utf8").trim());
  }
  await sleep(15000);   // a fresh install launches the Desktop: let it come up, then close it
  try { closeDesktop(); } catch { /* checked below */ }
  for (let i = 0; i < 45 && processesUnder(path.join(INSTALL, "Admin")).length; i++) await sleep(1000);
  for (const p of processesUnder(path.join(INSTALL, "Admin"))) { try { process.kill(p.pid); } catch { /* gone */ } }
  const ok = fs.existsSync(HOST) && binaryNames(HOST, STAGING_API_HOST);
  say(ok ? "  the staging Desktop is installed and closed" : "  REFUSED: the installed Desktop host is not a STAGING build");
  return ok;
}

// ---- the run ----
async function main() {
  say(`client_repair_test ${new Date().toISOString()} user=${os.userInfo().username}`);
  if (!has("qa-test-user")) { say("REFUSED: run only from Run-QaLaptopTests.ps1 in the dedicated QA test user (--qa-test-user)"); return 2; }
  if (os.userInfo().username.toLowerCase() !== QA_USER.toLowerCase()) {
    say(`REFUSED: this test runs only as the Windows user ${QA_USER} (this is ${os.userInfo().username})`); return 2;
  }
  if (fs.existsSync(BACKUP)) {
    // An earlier run stopped part way: the original Client is still set aside.
    // Never overwrite it; the recovery is the throwaway user's (INSTRUCTIONS.md).
    say(`REFUSED: an earlier client_repair run was interrupted (the original Client is still at ${BACKUP}). ` +
      `Recovery: remove the ${QA_USER} Windows user and create it again (INSTRUCTIONS.md, "If something goes wrong"), then run part 1 again from its first step.`);
    return 2;
  }
  if (reg(["query", LATCH_KEY, "/v", "UninstallInProgress"]).ok) { say("REFUSED: an uninstall intent is latched for this user"); return 2; }
  if (has("install-desktop")) return (await installDesktop()) ? 0 : 1;
  if (!fs.existsSync(CLIENT)) { say(`REFUSED: no installed Client at ${CLIENT}`); return 2; }
  if (!binaryNames(CLIENT, STAGING_API_HOST)) { say("REFUSED: the installed Client is not a STAGING build"); return 2; }
  if (!fs.existsSync(DESKTOP) || !fs.existsSync(HOST)) { say(`REFUSED: no installed Desktop at ${DESKTOP} (run with --install-desktop first)`); return 2; }
  if (!binaryNames(HOST, STAGING_API_HOST)) { say("REFUSED: the installed Desktop host is not a STAGING build"); return 2; }
  if (processesUnder(path.join(INSTALL, "Admin")).length) { say("REFUSED: the Desktop is running; close it first"); return 2; }

  // 1. The live signed manifest, verified with the PUBLIC staging registry.
  say("1. the live staging Client manifest");
  const r = await fetch(LIVE_MANIFEST_URL, { redirect: "follow" });
  const manifestText = await r.text();
  fs.writeFileSync(path.join(RESULTS, "live_client_manifest.json"), manifestText);
  check("the live manifest was fetched", r.status === 200, String(r.status));
  let verifyOut = "";
  let verified = false;
  try {
    verifyOut = execFileSync(process.execPath, [SIGNER, "verify", "--env", "staging", "--kind", "client",
      "--in", path.join(RESULTS, "live_client_manifest.json"), "--result", path.join(RESULTS, "live_client_manifest.verify.json")],
      { stdio: ["ignore", "pipe", "pipe"] }).toString().trim();
    verified = /^verified:/.test(verifyOut);
  } catch (e) { verifyOut = String(e.stdout || "") + String(e.stderr || ""); }
  check("the live manifest verifies under the staging public registry (hybrid_sign.mjs verify)", verified, verifyOut);
  let m = {};
  try { m = JSON.parse(manifestText); } catch { /* reported below */ }
  check("the manifest names a version, sha256, size and serial", !!m.version && /^[0-9a-f]{64}$/.test(m.sha256 || "") && m.size > 0 && m.serial > 0);
  if (!verified) return finish();

  // 2. Snapshot.
  say("2. snapshot");
  const arpExport = path.join(RESULTS, "arp_before.reg");
  const hadArp = reg(["export", ARP_KEY, arpExport, "/y"]).ok;
  check("the ARP entry exists before the test", hadArp);
  const serialFiles = () => (fs.existsSync(SECURITY) ? fs.readdirSync(SECURITY).filter((n) => /^manifest_serial-[0-9a-f]+\.json$/.test(n)) : []);
  for (const n of serialFiles()) fs.copyFileSync(path.join(SECURITY, n), path.join(RESULTS, "before_" + n));
  const clientHashBefore = sha256File(CLIENT);
  say(`  installed client sha256 ${clientHashBefore}; live manifest ${m.version} sha256 ${m.sha256} serial ${m.serial}`);

  // 3. The Client missing: exit, rename, ARP removed.
  say("3. make the Client missing");
  check("the Client exited on request", await shutdownClient());
  await sleep(1500);
  fs.renameSync(CLIENT, BACKUP);
  reg(["delete", ARP_KEY, "/f"]);
  check("the Client exe is gone and the ARP entry deleted", !fs.existsSync(CLIENT) && !reg(["query", ARP_KEY]).ok);

  let restoredOriginal = false;
  try {
    // 4. Start the Desktop; wait for the monitor's repair.
    say("4. start the Desktop and wait for its client repair (the monitor's first tick is ~120 s)");
    const mark = sizeOf(HOST_LOG);
    spawn(DESKTOP, [], { detached: true, stdio: "ignore", cwd: path.dirname(DESKTOP) }).unref();
    let tail = "";
    const end = Date.now() + 8 * 60 * 1000;
    while (Date.now() < end) {
      await sleep(5000);
      tail = readFrom(HOST_LOG, mark);
      if (/client_health: repair complete|client_health: (manifest refused|manifest fetch failed|client download failed|client sha256 mismatch|client size mismatch|staged client failed|client placement failed|repaired client)/.test(tail)) break;
    }
    fs.writeFileSync(path.join(RESULTS, "admin_host.log.tail.txt"), tail);
    const lines = tail.split(/\r?\n/).filter((l) => /client_health|QA issuer rollover|tls=/.test(l));
    for (const l of lines) say("  log: " + l);
    check("the Desktop logged 'client_health: repair started'", /client_health: repair started/.test(tail));
    check(`the Desktop logged 'client_health: repair complete (client ${m.version} answering)'`,
      tail.includes(`client_health: repair complete (client ${m.version} answering)`));

    // 5. Verify what it placed and wrote.
    say("5. verify the repair");
    check("the Client exe is back", fs.existsSync(CLIENT));
    const placed = fs.existsSync(CLIENT) ? sha256File(CLIENT) : "";
    check("its SHA-256 is the signed manifest's", placed === m.sha256, placed);
    const arp = reg(["query", ARP_KEY]);
    check("the ARP entry was written", arp.ok);
    const val = (name) => { const mm = arp.out.match(new RegExp(`^\\s+${name}\\s+REG_\\w+\\s+(.*)$`, "m")); return mm ? mm[1].trim() : ""; };
    check(`ARP DisplayVersion is ${m.version}`, val("DisplayVersion") === m.version, val("DisplayVersion"));
    check("ARP UninstallString names the managed exe", val("UninstallString") === `"${CLIENT}" --uninstall`, val("UninstallString"));
    check("ARP DisplayName is VIRULE", val("DisplayName") === "VIRULE", val("DisplayName"));
    fs.writeFileSync(path.join(RESULTS, "arp_after_repair.txt"), arp.out);
    // One record per manifest url: some record must now hold the live serial.
    const serials = [];
    for (const n of serialFiles()) {
      fs.copyFileSync(path.join(SECURITY, n), path.join(RESULTS, "after_" + n));
      try { serials.push(Number(JSON.parse(fs.readFileSync(path.join(SECURITY, n), "utf8")).serial) || 0); } catch { /* reported */ }
    }
    check(`a Desktop serial record holds the live serial ${m.serial}`, serials.includes(Number(m.serial)), serials.join(","));
    const h = await waitHello(30000);
    check(`the repaired Client answers on 47612 as ${m.version}`, !!h && h.includes(`"version":"${m.version}"`), h || "no hello");
  } finally {
    // 6. Close the Desktop, stop the Client, put the ORIGINAL back exactly.
    say("6. restore");
    try { closeDesktop(); } catch { /* reported by the process check */ }
    for (let i = 0; i < 45 && processesUnder(path.join(INSTALL, "Admin")).length; i++) await sleep(1000);
    for (const p of processesUnder(path.join(INSTALL, "Admin"))) { try { process.kill(p.pid); } catch { /* gone */ } }
    await shutdownClient();
    await sleep(1500);
    try {
      if (fs.existsSync(BACKUP)) {
        if (fs.existsSync(CLIENT)) fs.rmSync(CLIENT, { force: true });
        fs.renameSync(BACKUP, CLIENT);
      }
      restoredOriginal = fs.existsSync(CLIENT) && sha256File(CLIENT) === clientHashBefore;
    } catch (e) { say("  restore of the exe failed: " + e.message); }
    reg(["delete", ARP_KEY, "/f"]);
    if (hadArp) reg(["import", arpExport]);
    const after = path.join(RESULTS, "arp_after_restore.reg");
    const arpBack = !hadArp || (reg(["export", ARP_KEY, after, "/y"]).ok &&
      fs.readFileSync(after).equals(fs.readFileSync(arpExport)));
    check("restored: the original Client exe (same SHA-256)", restoredOriginal);
    check("restored: the original ARP entry, byte for byte (reg export)", arpBack);
    spawn(CLIENT, [], { detached: true, stdio: "ignore", cwd: path.dirname(CLIENT) }).unref();
    check("the restored Client answers again", !!(await waitHello(60000)));
  }
  return finish();
}
function finish() {
  say(`\n${pass} passed, ${fail} failed`);
  return fail === 0 ? 0 : 1;
}

main().then((code) => process.exit(code)).catch((e) => { say("harness error: " + (e && e.stack || e)); process.exit(2); });
