// THE HYBRID UNINSTALL AUTHORIZATION AND THE ONE LARGER PAGE FRAME
// (post-quantum spec section 9; client/uninstall_authorization.hpp,
// client/bridge.hpp). Built TWICE by tests\bridge_uninstall\run_tests.bat, as
// a production build and as a staging build, with TEST keys only
// (tests\common\pqc_test_keys.hpp).
//
//   THE CHECK (check_in, a test key table): a hybrid `client` authorization
//   over virule-client-uninstall.h1|kid|nonce|timestamp is accepted once; a
//   legacy-only one (no hybrid signature) is refused; a tampered token, a
//   mixed token, a token over the .v1 message or other fields, another
//   purpose's kid and an unknown kid are refused; the 600-second freshness
//   window and the nonce grammar are unchanged; a nonce is consumed only by
//   an authorization that verified. This build's REAL table holds a `client`
//   key of its own environment only, and refuses a test key's token.
//
//   THE BRIDGE (the real handle_client over a loopback connection on an
//   EPHEMERAL port; never 47612, no client started): a page frame of 4096
//   bytes is still handled; any page frame over 4096 bytes that is not a
//   text frame of type "uninstall" (status, an unknown type, uninstall_local,
//   a ping) closes the connection as before; an uninstall frame carrying the
//   hybrid authorization (about 4.8 KB) is accepted and starts the uninstall
//   with the page's delete_data choice; a legacy-only, tampered, wrong-purpose
//   or replayed one answers the ordinary error and the connection stays open;
//   an uninstall frame over kMaxUninstallFrameBytes closes it; nothing wired
//   = refused; a local (no Origin) connection keeps its own bound; the status
//   answer lists the "uninstall_h1" capability.
//
// The process's LOCALAPPDATA and USERPROFILE point at a fresh %TEMP% sandbox
// for the whole run (the bridge logs and reads the capability record there),
// so the owner's own installation is never touched.

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <atomic>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <string>
#include <thread>
#include <vector>

#include "client/bridge.hpp"
#include "client/uninstall_authorization.hpp"
#include "shared/hybrid_table.hpp"
#include "../common/pqc_test_keys.hpp"

namespace ua = vclient::uninstall_authorization;
namespace br = vclient::bridge;
namespace pqc = virule::core::pqc;
namespace lp = virule::core::launch_policy;
namespace fs = std::filesystem;

static int g_pass = 0, g_fail = 0;
static void check(const std::string& name, bool ok) {
    if (ok) { ++g_pass; std::printf("ok   %s\n", name.c_str()); }
    else { ++g_fail; std::printf("FAIL %s\n", name.c_str()); }
}

static testkeys::Table g_table;
static const std::string CLIENT_KID = "s-client-7";

static std::string utc(std::int64_t epoch) {
    std::tm tm{};
    const std::time_t t = static_cast<std::time_t>(epoch);
    gmtime_s(&tm, &t);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm);
    return buf;
}

static std::string random_nonce() {
    unsigned char b[16];
    (void)pqc::os_random(b, sizeof(b));
    return pqc::to_lower_hex(b, sizeof(b));
}

static std::string h1(const std::string& kid, const std::string& nonce, const std::string& ts) {
    return "virule-client-uninstall.h1|" + kid + "|" + nonce + "|" + ts;
}

static std::string flip(std::string s, size_t at) {
    s[at] = s[at] == 'A' ? 'B' : 'A';
    return s;
}

// ------------------------------------------------------------ the check ----

static void check_tests() {
    const std::int64_t now = static_cast<std::int64_t>(time(nullptr));
    const std::string ts = utc(now);
    const auto& client = g_table.key(CLIENT_KID);
    ua::NonceLedger ledger;
    auto run = [&](const std::string& nonce, const std::string& t, const std::string& token) {
        return ua::check_in(g_table.data(), g_table.size(), nonce, t, token, now, ledger);
    };

    const std::string n1 = random_nonce();
    const std::string good = testkeys::sign(client, h1(CLIENT_KID, n1, ts));
    check("check: a hybrid client authorization is accepted", run(n1, ts, good) == ua::Verdict::Accepted);
    check("check: ...once (the same nonce again is a replay)", run(n1, ts, good) == ua::Verdict::Replayed);

    const std::string n2 = random_nonce();
    check("check: a legacy-only authorization (no hybrid signature) is refused",
          run(n2, ts, "") == ua::Verdict::NoHybridSignature);
    const std::string t2 = testkeys::sign(client, h1(CLIENT_KID, n2, ts));
    const size_t ml_at = t2.size() - 10, ed_at = 4 + CLIENT_KID.size() + 1 + 10;
    check("check: a tampered ML-DSA-65 half is refused", run(n2, ts, flip(t2, ml_at)) == ua::Verdict::Invalid);
    check("check: a tampered Ed25519 half is refused", run(n2, ts, flip(t2, ed_at)) == ua::Verdict::Invalid);
    check("check: ...and neither consumed the nonce (the genuine one is then accepted)",
          run(n2, ts, t2) == ua::Verdict::Accepted);

    const std::string n3 = random_nonce();
    check("check: a token over another nonce is refused",
          run(n3, ts, testkeys::sign(client, h1(CLIENT_KID, random_nonce(), ts))) == ua::Verdict::Invalid);
    check("check: a token over another timestamp is refused",
          run(n3, ts, testkeys::sign(client, h1(CLIENT_KID, n3, utc(now - 5)))) == ua::Verdict::Invalid);
    check("check: a token over the legacy .v1 message is refused",
          run(n3, ts, testkeys::sign(client, "virule-client-uninstall.v1|" + n3 + "|" + ts)) == ua::Verdict::Invalid);
    check("check: a mixed token (ML-DSA-65 half by another key) is refused",
          run(n3, ts, testkeys::sign_mixed(client, g_table.key("s-qa-7"), h1(CLIENT_KID, n3, ts))) == ua::Verdict::Invalid);
    check("check: another purpose's kid (qa) over the same message is refused",
          run(n3, ts, testkeys::sign(g_table.key("s-qa-7"), h1("s-qa-7", n3, ts))) == ua::Verdict::Invalid);
    check("check: another purpose's kid (eval) over the same message is refused",
          run(n3, ts, testkeys::sign(g_table.key("s-eval-7"), h1("s-eval-7", n3, ts))) == ua::Verdict::Invalid);
    const auto stranger = testkeys::make("s-client-8", pqc::Purpose::Client);
    check("check: a client kid that is not in the table is refused",
          run(n3, ts, testkeys::sign(stranger, h1("s-client-8", n3, ts))) == ua::Verdict::Invalid);

    // Freshness: within 600 s either way, inclusive, as before.
    for (const std::int64_t off : { -600LL, 600LL }) {
        const std::string n = random_nonce(), t = utc(now + off);
        check("check: a timestamp " + std::to_string(off) + " s from now is fresh",
              run(n, t, testkeys::sign(client, h1(CLIENT_KID, n, t))) == ua::Verdict::Accepted);
    }
    for (const std::int64_t off : { -601LL, 601LL }) {
        const std::string n = random_nonce(), t = utc(now + off);
        check("check: a timestamp " + std::to_string(off) + " s from now is stale",
              run(n, t, testkeys::sign(client, h1(CLIENT_KID, n, t))) == ua::Verdict::Stale);
    }
    // Grammar.
    const std::string n4 = random_nonce();
    const std::string t4 = testkeys::sign(client, h1(CLIENT_KID, n4, ts));
    std::string upper = n4;
    for (char& c : upper) c = (c >= 'a' && c <= 'f') ? char(c - 32) : c;
    check("check: an uppercase nonce is malformed", upper == n4 || run(upper, ts, t4) == ua::Verdict::Malformed);
    check("check: a 31-character nonce is malformed", run(n4.substr(1), ts, t4) == ua::Verdict::Malformed);
    check("check: a non-canonical timestamp is malformed",
          run(n4, ts.substr(0, 10) + " " + ts.substr(11), t4) == ua::Verdict::Malformed);
    check("check: a token that is not vh1 grammar is malformed", run(n4, ts, "vh1.s-client-7.x.y") == ua::Verdict::Malformed);
    check("check: a 128-hex legacy signature in the hybrid field is malformed",
          run(n4, ts, std::string(128, 'a')) == ua::Verdict::Malformed);
    check("check: (control) the untouched authorization still verifies", run(n4, ts, t4) == ua::Verdict::Accepted);

    // This build's REAL table.
    const char want = vclient::env::kStaging ? 's' : 'p';
    size_t client_keys = 0;
    bool own_env_only = true;
    for (size_t i = 0; i < vclient::hybrid_table::size(); ++i) {
        const auto& e = vclient::hybrid_table::data()[i];
        if (e.purpose == pqc::Purpose::Client) ++client_keys;
        if (e.kid[0] != want) own_env_only = false;
    }
    check(std::string("real table: this build (") + (vclient::env::kStaging ? "staging" : "production") +
              ") carries a client key", client_keys >= 1 && !vclient::hybrid_table::kTestKeys);
    check("real table: ...and only its own environment's kids", own_env_only);
    const std::string n5 = random_nonce();
    check("real table: a test key's authorization is refused by the shipped check",
          ua::check(n5, ts, testkeys::sign(client, h1(CLIENT_KID, n5, ts))) == ua::Verdict::Invalid);
}

// ----------------------------------------------------------- the bridge ----

struct Conn {
    SOCKET c = INVALID_SOCKET;
    std::thread server;
};

static void send_raw(SOCKET s, const std::string& data) {
    (void)br::send_all(s, data.data(), data.size());
}

static void send_masked(SOCKET s, unsigned char opcode, const std::string& payload) {
    auto byte = [](size_t v) { return static_cast<char>(static_cast<unsigned char>(v & 0xFF)); };
    std::string f;
    f += byte(0x80u | opcode);
    const unsigned char mask[4] = { 0x12, 0x34, 0x56, 0x78 };
    if (payload.size() < 126) {
        f += byte(0x80u | payload.size());
    } else {
        f += byte(0x80u | 126u);
        f += byte(payload.size() >> 8);
        f += byte(payload.size());
    }
    f.append(reinterpret_cast<const char*>(mask), 4);
    for (size_t i = 0; i < payload.size(); ++i) f += char(payload[i] ^ mask[i & 3]);
    send_raw(s, f);
}

// One server frame; false = the connection closed (or reset) or timed out.
static bool read_frame(SOCKET s, unsigned char& opcode, std::string& payload, bool* timed_out = nullptr) {
    unsigned char head[2];
    int got = 0;
    while (got < 2) {
        const int r = recv(s, reinterpret_cast<char*>(head) + got, 2 - got, 0);
        if (r <= 0) {
            if (timed_out) *timed_out = (r < 0 && WSAGetLastError() == WSAETIMEDOUT);
            return false;
        }
        got += r;
    }
    opcode = head[0] & 0x0F;
    size_t len = head[1] & 0x7F;
    if (len == 126) {
        unsigned char ext[2];
        if (!br::recv_exact(s, ext, 2)) return false;
        len = (size_t(ext[0]) << 8) | ext[1];
    }
    payload.assign(len, '\0');
    return len == 0 || br::recv_exact(s, reinterpret_cast<unsigned char*>(payload.data()), len);
}

// A connection to the real handle_client on an ephemeral loopback port.
// `origin` empty = a local control connection. Returns after the hello.
static bool open_conn(Conn& conn, const std::string& origin) {
    const SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    int alen = sizeof(a);
    if (bind(l, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0 || listen(l, 1) != 0 ||
        getsockname(l, reinterpret_cast<sockaddr*>(&a), &alen) != 0) {
        closesocket(l);
        return false;
    }
    conn.c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (connect(conn.c, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) { closesocket(l); return false; }
    const SOCKET s = accept(l, nullptr, nullptr);
    closesocket(l);
    if (s == INVALID_SOCKET) return false;
    conn.server = std::thread([s]() {
        br::handle_client(s);
        shutdown(s, SD_BOTH);
        closesocket(s);
    });
    DWORD timeout = 5000;
    setsockopt(conn.c, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
    std::string req = "GET /v1 HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                      "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n";
    if (!origin.empty()) req += "Origin: " + origin + "\r\n";
    req += "\r\n";
    send_raw(conn.c, req);
    std::string resp;
    while (resp.find("\r\n\r\n") == std::string::npos) {
        char buf[512];
        const int r = recv(conn.c, buf, sizeof(buf), 0);
        if (r <= 0) return false;
        resp.append(buf, size_t(r));
    }
    if (resp.rfind("HTTP/1.1 101", 0) != 0) return false;
    unsigned char op = 0;
    std::string hello;
    return read_frame(conn.c, op, hello) && hello.find("\"virule_client\":1") != std::string::npos;
}

static void close_conn(Conn& conn) {
    if (conn.c != INVALID_SOCKET) {
        shutdown(conn.c, SD_BOTH);
        closesocket(conn.c);
        conn.c = INVALID_SOCKET;
    }
    if (conn.server.joinable()) conn.server.join();
}

// The frame closes the connection (a dropped frame), never answered.
static bool dropped(const std::string& origin, unsigned char opcode, const std::string& payload) {
    Conn conn;
    if (!open_conn(conn, origin)) { close_conn(conn); return false; }
    send_masked(conn.c, opcode, payload);
    unsigned char op = 0;
    std::string answer;
    bool timed_out = false;
    const bool got = read_frame(conn.c, op, answer, &timed_out);
    close_conn(conn);
    return !got && !timed_out;
}

// The text answer to one frame on an open connection ("" = none).
static std::string answer(Conn& conn, unsigned char opcode, const std::string& payload) {
    send_masked(conn.c, opcode, payload);
    unsigned char op = 0;
    std::string a;
    if (!read_frame(conn.c, op, a)) return "";
    return a;
}

// A frame of exactly `size` bytes: `{"type":"<type>","pad":"xxxx..."}`.
static std::string padded(const std::string& type, size_t size) {
    const std::string head = "{\"type\":\"" + type + "\",\"pad\":\"";
    return head + std::string(size - head.size() - 2, 'x') + "\"}";
}

// The page's frame (v1_mvp_site src/client/uninstallFrame.ts, hybrid form):
// type, nonce, timestamp, the legacy signature, hybrid_signature, delete_data.
static std::string uninstall_frame(const std::string& nonce, const std::string& ts,
                                   const std::string& hybrid, bool delete_data,
                                   const std::string& extra = "") {
    std::string f = "{\"type\":\"uninstall\",\"nonce\":\"" + nonce + "\",\"timestamp\":\"" + ts +
                    "\",\"signature\":\"" + std::string(128, 'e') + "\"";
    if (!hybrid.empty()) f += ",\"hybrid_signature\":\"" + hybrid + "\"";
    f += extra;
    f += std::string(",\"delete_data\":") + (delete_data ? "true" : "false") + "}";
    return f;
}

static std::atomic<int> g_uninstalls{ 0 };
static std::atomic<int> g_last_delete{ -1 };

// The bridge answers uninstall_started BEFORE it calls on_uninstall (on its
// own thread), so a started uninstall is awaited, briefly.
static bool uninstalls_reach(int n) {
    for (int i = 0; i < 200 && g_uninstalls.load() < n; ++i) Sleep(10);
    return g_uninstalls.load() == n;
}

static void bridge_tests() {
    const std::string page = lp::kSiteOrigins[0];
    check("bridge: precondition, the page origin is this build's site", br::origin_allowed(page));
    ua::NonceLedger ledger;
    br::g_callbacks.uninstall_authorized = [&ledger](const std::string& n, const std::string& t, const std::string& h) {
        return ua::check_in(g_table.data(), g_table.size(), n, t, h, static_cast<std::int64_t>(time(nullptr)), ledger) ==
               ua::Verdict::Accepted;
    };
    br::g_callbacks.on_uninstall = [](bool delete_data) {
        ++g_uninstalls;
        g_last_delete.store(delete_data ? 1 : 0);
    };
    const auto& client = g_table.key(CLIENT_KID);
    auto fresh = [&](std::string& nonce, std::string& ts) {
        nonce = random_nonce();
        ts = utc(static_cast<std::int64_t>(time(nullptr)));
        return testkeys::sign(client, h1(CLIENT_KID, nonce, ts));
    };

    // The 4096-byte page bound, unchanged for everything but uninstall.
    {
        Conn conn;
        check("bridge: page connection opens", open_conn(conn, page));
        check("bridge: a 4096-byte page frame is still handled (an unknown type answers error)",
              answer(conn, 0x1, padded("nonesuch", 4096)) == "{\"type\":\"error\"}");
        const std::string ping(4096, 'p');
        check("bridge: a 4096-byte page ping is still answered", answer(conn, 0x9, ping) == ping);
        close_conn(conn);
    }
    check("bridge: a 4097-byte page status frame closes the connection", dropped(page, 0x1, padded("status", 4097)));
    check("bridge: a 5000-byte page status frame closes the connection", dropped(page, 0x1, padded("status", 5000)));
    check("bridge: a 4097-byte page frame of an unknown type closes the connection", dropped(page, 0x1, padded("nonesuch", 4097)));
    check("bridge: a 4097-byte page uninstall_local frame closes the connection", dropped(page, 0x1, padded("uninstall_local", 4097)));
    check("bridge: a 4097-byte page ping closes the connection", dropped(page, 0x9, std::string(4097, 'p')));
    check("bridge: a 4097-byte page binary frame that says uninstall closes the connection",
          dropped(page, 0x2, padded("uninstall", 4097)));
    check("bridge: a page frame whose first type is not uninstall closes the connection",
          dropped(page, 0x1, "{\"type\":\"status\",\"x\":{\"type\":\"uninstall\"}," + padded("x", 4200).substr(1)));

    // The hybrid uninstall frame.
    std::string n, ts;
    const std::string tok = fresh(n, ts);
    const std::string frame = uninstall_frame(n, ts, tok, false);
    check("bridge: the hybrid uninstall frame is over 4096 bytes and within kMaxUninstallFrameBytes (" +
              std::to_string(frame.size()) + " <= " + std::to_string(br::kMaxUninstallFrameBytes) + ")",
          frame.size() > br::kMaxFrameBytes && frame.size() <= br::kMaxUninstallFrameBytes);
    const std::string longest = "vh1.s-client-9999." + std::string(pqc::kEd25519SigB64, 'A') + "." +
                                std::string(pqc::kMlDsa65SigB64, 'A');
    check("bridge: ...even with the longest client kid and delete_data:false",
          uninstall_frame(n, ts, longest, false).size() <= br::kMaxUninstallFrameBytes);
    {
        Conn conn;
        check("bridge: page connection opens (uninstall)", open_conn(conn, page));
        g_uninstalls = 0;
        check("bridge: a verified hybrid uninstall frame starts the uninstall",
              answer(conn, 0x1, frame) == "{\"type\":\"uninstall_started\"}" && uninstalls_reach(1) && g_last_delete == 0);
        check("bridge: the same authorization again (replay) answers error, the connection stays",
              answer(conn, 0x1, frame) == "{\"type\":\"error\"}" && g_uninstalls == 1);
        std::string n2, ts2;
        (void)fresh(n2, ts2);
        check("bridge: a legacy-only uninstall frame (no hybrid_signature) answers error",
              answer(conn, 0x1, uninstall_frame(n2, ts2, "", false)) == "{\"type\":\"error\"}" && g_uninstalls == 1);
        const std::string tok3 = fresh(n2, ts2);
        check("bridge: a tampered hybrid signature answers error",
              answer(conn, 0x1, uninstall_frame(n2, ts2, flip(tok3, tok3.size() - 7), false)) == "{\"type\":\"error\"}" &&
                  g_uninstalls == 1);
        check("bridge: a wrong-purpose (qa) hybrid signature answers error",
              answer(conn, 0x1, uninstall_frame(n2, ts2, testkeys::sign(g_table.key("s-qa-7"), h1("s-qa-7", n2, ts2)), false)) ==
                      "{\"type\":\"error\"}" &&
                  g_uninstalls == 1);
        check("bridge: ...and the genuine one for that nonce is still accepted, with delete_data:true",
              answer(conn, 0x1, uninstall_frame(n2, ts2, tok3, true)) == "{\"type\":\"uninstall_started\"}" &&
                  uninstalls_reach(2) && g_last_delete == 1);
        // Exactly at the bound is admitted.
        std::string n4, ts4;
        const std::string tok4 = fresh(n4, ts4);
        const std::string base = uninstall_frame(n4, ts4, tok4, false, ",\"pad\":\"\"");
        const std::string at_bound = uninstall_frame(n4, ts4, tok4, false,
            ",\"pad\":\"" + std::string(br::kMaxUninstallFrameBytes - base.size(), 'x') + "\"");
        check("bridge: an uninstall frame of exactly kMaxUninstallFrameBytes is admitted",
              at_bound.size() == br::kMaxUninstallFrameBytes &&
                  answer(conn, 0x1, at_bound) == "{\"type\":\"uninstall_started\"}" && uninstalls_reach(3));
        close_conn(conn);
    }
    {
        std::string n5, ts5;
        const std::string tok5 = fresh(n5, ts5);
        const std::string base = uninstall_frame(n5, ts5, tok5, false, ",\"pad\":\"\"");
        const std::string over = uninstall_frame(n5, ts5, tok5, false,
            ",\"pad\":\"" + std::string(br::kMaxUninstallFrameBytes + 1 - base.size(), 'x') + "\"");
        g_uninstalls = 0;
        check("bridge: an uninstall frame one byte over kMaxUninstallFrameBytes closes the connection",
              over.size() == br::kMaxUninstallFrameBytes + 1 && dropped(page, 0x1, over) && g_uninstalls == 0);
    }
    {
        // Nothing wired = refused (fail closed).
        auto saved = br::g_callbacks.uninstall_authorized;
        br::g_callbacks.uninstall_authorized = nullptr;
        Conn conn;
        std::string n6, ts6;
        const std::string tok6 = fresh(n6, ts6);
        g_uninstalls = 0;
        check("bridge: with no authorization check wired, a valid frame answers error",
              open_conn(conn, page) && answer(conn, 0x1, uninstall_frame(n6, ts6, tok6, false)) == "{\"type\":\"error\"}" &&
                  g_uninstalls == 0);
        close_conn(conn);
        br::g_callbacks.uninstall_authorized = saved;
    }
    {
        // A LOCAL control connection keeps its own bound and never takes a
        // page uninstall.
        Conn conn;
        check("bridge: local connection opens", open_conn(conn, ""));
        check("bridge: a 5000-byte local frame is handled as before (local bound)",
              answer(conn, 0x1, padded("nonesuch", 5000)) == "{\"type\":\"error\"}");
        std::string n7, ts7;
        const std::string tok7 = fresh(n7, ts7);
        g_uninstalls = 0;
        check("bridge: a local connection's uninstall frame answers error (page only, unchanged)",
              answer(conn, 0x1, uninstall_frame(n7, ts7, tok7, false)) == "{\"type\":\"error\"}" && g_uninstalls == 0);
        close_conn(conn);
    }
    const std::string status = br::build_status_message("null");
    check("bridge: the status answer lists the uninstall_h1 capability",
          status.find("\"capabilities\":[\"qa\",\"admin\",\"uninstall\",\"uninstall_h1\"]") != std::string::npos);
    check("bridge: ...and stays within a page frame", status.size() <= br::kMaxFrameBytes);
}

int main() {
    // Sandbox the per-user data root for the whole run.
    wchar_t tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    const fs::path sandbox = fs::path(tmp) / (L"virule-bridge-uninstall-test-" + std::to_wstring(GetCurrentProcessId()));
    fs::create_directories(sandbox / L"Local");
    SetEnvironmentVariableW(L"LOCALAPPDATA", (sandbox / L"Local").c_str());
    SetEnvironmentVariableW(L"USERPROFILE", sandbox.c_str());
    _wputenv_s(L"LOCALAPPDATA", (sandbox / L"Local").c_str());
    _wputenv_s(L"USERPROFILE", sandbox.c_str());

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) { std::printf("FAIL WSAStartup\n"); return 1; }

    g_table.keys.push_back(testkeys::make(CLIENT_KID, pqc::Purpose::Client));
    g_table.keys.push_back(testkeys::make("s-qa-7", pqc::Purpose::Qa));
    g_table.keys.push_back(testkeys::make("s-eval-7", pqc::Purpose::Eval));
    g_table.build();

    check_tests();
    bridge_tests();

    WSACleanup();
    std::error_code ec;
    fs::remove_all(sandbox, ec);
    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
