// THE CHALLENGE-BOUND HYBRID UNINSTALL AUTHORIZATION AND THE ONE LARGER PAGE
// FRAME (post-quantum spec section 9; client/uninstall_authorization.hpp,
// client/bridge.hpp; owner request 2026-12-08, docs/sows/
// SOW_UNINSTALL_AUTHORIZATION_BINDING_2026-12-08.md). Built TWICE by
// tests\bridge_uninstall\run_tests.bat, as a production build and as a
// staging build, with TEST keys only (tests\common\pqc_test_keys.hpp).
//
//   THE CHECK (check_in, a test key table, explicit clocks and stores): a
//   `client` authorization over
//   virule-client-uninstall.h2|kid|challenge|keep|delete|timestamp is accepted
//   ONCE for a live challenge of the store; refused: the other choice, a
//   malformed choice, an unknown challenge, another store's challenge (a
//   restart, a reinstallation, another machine), a consumed challenge (also
//   after a refusal: the first presentation consumes), an expired challenge,
//   two concurrent presentations of one challenge (exactly one wins), the
//   older .h1 message, the legacy .v1 message, no token, tampered and mixed
//   tokens, another purpose's kid, an unknown kid, a stale timestamp; the
//   store keeps at most kMaxChallenges. This build's REAL table refuses a
//   test key's token.
//
//   THE BRIDGE (the real handle_client over a loopback connection on an
//   EPHEMERAL port; never 47612, no client started): uninstall_challenge is
//   answered to a page and refused to a local connection, with nothing
//   wired, and while an uninstall runs; the challenge frame (about 4.8 KB) is
//   admitted and starts the uninstall with EXACTLY the verified choice; the
//   same frame again, a flipped or duplicated delete_data, an older .h1 or
//   legacy frame, a tampered or wrong-purpose token, a frame for another
//   connection's consumed challenge answer the ordinary error and the
//   connection stays open; a frame verified as keep never deletes; the
//   4096-byte bound is unchanged for everything else; nothing wired =
//   refused; a local (no Origin) connection never takes a page uninstall;
//   the status answer lists uninstall_c1 and no longer uninstall_h1.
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

static std::string h2(const std::string& kid, const std::string& c, bool del, const std::string& ts) {
    return "virule-client-uninstall.h2|" + kid + "|" + c + "|" + (del ? "delete" : "keep") + "|" + ts;
}

static std::string flip(std::string s, size_t at) {
    s[at] = s[at] == 'A' ? 'B' : 'A';
    return s;
}

// ------------------------------------------------------------ the check ----

static void check_tests() {
    const std::int64_t now = static_cast<std::int64_t>(time(nullptr));
    const std::int64_t mono = 1000;   // an explicit monotonic clock
    const std::string ts = utc(now);
    const auto& client = g_table.key(CLIENT_KID);
    ua::ChallengeStore store;
    auto run = [&](const std::string& c, int del, const std::string& t, const std::string& token,
                   std::int64_t at = 1000, ua::ChallengeStore* s = nullptr) {
        return ua::check_in(g_table.data(), g_table.size(), c, del, t, token, now, at, s ? *s : store);
    };
    auto issue = [&](ua::ChallengeStore& s, std::int64_t at = 1000) { return ua::issue_in(s, at); };

    const std::string c1 = issue(store);
    check("challenge: 64 lowercase hex from the CSPRNG", ua::is_challenge_grammar(c1));
    check("challenge: two issues differ", issue(store) != c1);
    const std::string keep1 = testkeys::sign(client, h2(CLIENT_KID, c1, false, ts));
    check("check: a keep authorization for a live challenge is accepted", run(c1, 0, ts, keep1) == ua::Verdict::Accepted);
    check("check: ...once (the same authorization again: the challenge is consumed)",
          run(c1, 0, ts, keep1) == ua::Verdict::UnknownChallenge);

    // The choice is bound.
    const std::string c2 = issue(store);
    check("check: a keep authorization presented as delete is refused (choice bound)",
          run(c2, 1, ts, testkeys::sign(client, h2(CLIENT_KID, c2, false, ts))) == ua::Verdict::Invalid);
    check("check: ...and that refusal consumed the challenge (no retry with it)",
          run(c2, 0, ts, testkeys::sign(client, h2(CLIENT_KID, c2, false, ts))) == ua::Verdict::UnknownChallenge);
    const std::string c3 = issue(store);
    check("check: a delete authorization presented as keep is refused (choice bound)",
          run(c3, 0, ts, testkeys::sign(client, h2(CLIENT_KID, c3, true, ts))) == ua::Verdict::Invalid);
    const std::string c4 = issue(store);
    check("check: a malformed choice is refused", run(c4, -1, ts, testkeys::sign(client, h2(CLIENT_KID, c4, false, ts))) ==
                                                      ua::Verdict::MalformedChoice);
    const std::string c5 = issue(store);
    check("check: a delete authorization for a live challenge is accepted",
          run(c5, 1, ts, testkeys::sign(client, h2(CLIENT_KID, c5, true, ts))) == ua::Verdict::Accepted);

    // The challenge is this store's own (restart, reinstallation, machine).
    ua::ChallengeStore other;
    const std::string foreign = issue(other);
    check("check: another process's challenge (a restart or another machine) is refused",
          run(foreign, 0, ts, testkeys::sign(client, h2(CLIENT_KID, foreign, false, ts))) == ua::Verdict::UnknownChallenge);
    ua::ChallengeStore restarted;   // the same Client started again: an empty store
    const std::string before = issue(store);
    const std::string before_tok = testkeys::sign(client, h2(CLIENT_KID, before, false, ts));
    check("check: an authorization issued before a restart is refused after it",
          run(before, 0, ts, before_tok, 1000, &restarted) == ua::Verdict::UnknownChallenge);
    const std::string never = std::string(64, 'a');
    check("check: a challenge never issued is refused",
          run(never, 0, ts, testkeys::sign(client, h2(CLIENT_KID, never, false, ts))) == ua::Verdict::UnknownChallenge);
    check("check: a malformed challenge is refused", run("abc", 0, ts, before_tok) == ua::Verdict::UnknownChallenge);

    // Expiry by the monotonic clock.
    const std::string c6 = issue(store, mono);
    check("check: a challenge presented after kChallengeSeconds is refused (expired)",
          run(c6, 0, ts, testkeys::sign(client, h2(CLIENT_KID, c6, false, ts)), mono + ua::kChallengeSeconds + 1) ==
              ua::Verdict::ChallengeExpired);
    const std::string c7 = issue(store, mono);
    check("check: a challenge presented at exactly kChallengeSeconds is still live",
          run(c7, 0, ts, testkeys::sign(client, h2(CLIENT_KID, c7, false, ts)), mono + ua::kChallengeSeconds) ==
              ua::Verdict::Accepted);

    // The store bound.
    ua::ChallengeStore bounded;
    const std::string first = issue(bounded);
    for (size_t i = 0; i < ua::kMaxChallenges; ++i) (void)issue(bounded);
    check("check: beyond kMaxChallenges the oldest challenge is dropped",
          run(first, 0, ts, testkeys::sign(client, h2(CLIENT_KID, first, false, ts)), 1000, &bounded) ==
              ua::Verdict::UnknownChallenge);

    // Concurrent presentations of one challenge: exactly one wins.
    {
        const std::string cc = issue(store);
        const std::string tok = testkeys::sign(client, h2(CLIENT_KID, cc, false, ts));
        std::atomic<int> accepted{ 0 };
        std::vector<std::thread> threads;
        for (int i = 0; i < 8; ++i) {
            threads.emplace_back([&]() { if (run(cc, 0, ts, tok) == ua::Verdict::Accepted) ++accepted; });
        }
        for (auto& t : threads) t.join();
        check("check: eight concurrent presentations of one authorization: exactly one accepted", accepted == 1);
    }

    // No downgrade, and every other refusal.
    const std::string c8 = issue(store);
    check("check: a token over the older .h1 message is refused",
          run(c8, 0, ts, testkeys::sign(client, "virule-client-uninstall.h1|" + CLIENT_KID + "|" + c8.substr(0, 32) + "|" + ts)) ==
              ua::Verdict::Invalid);
    const std::string c9 = issue(store);
    check("check: a token over the legacy .v1 message is refused",
          run(c9, 0, ts, testkeys::sign(client, "virule-client-uninstall.v1|" + c9.substr(0, 32) + "|" + ts)) ==
              ua::Verdict::Invalid);
    const std::string c10 = issue(store);
    check("check: no hybrid token is refused", run(c10, 0, ts, "") == ua::Verdict::NoHybridSignature);
    const std::string c11 = issue(store);
    const std::string t11 = testkeys::sign(client, h2(CLIENT_KID, c11, false, ts));
    const size_t ml_at = t11.size() - 10, ed_at = 4 + CLIENT_KID.size() + 1 + 10;
    check("check: a tampered ML-DSA-65 half is refused", run(c11, 0, ts, flip(t11, ml_at)) == ua::Verdict::Invalid);
    const std::string c12 = issue(store);
    check("check: a tampered Ed25519 half is refused",
          run(c12, 0, ts, flip(testkeys::sign(client, h2(CLIENT_KID, c12, false, ts)), ed_at)) == ua::Verdict::Invalid);
    const std::string c13 = issue(store);
    check("check: a mixed token (ML-DSA-65 half by another key) is refused",
          run(c13, 0, ts, testkeys::sign_mixed(client, g_table.key("s-qa-7"), h2(CLIENT_KID, c13, false, ts))) == ua::Verdict::Invalid);
    const std::string c14 = issue(store);
    check("check: another purpose's kid (qa) over the same message is refused",
          run(c14, 0, ts, testkeys::sign(g_table.key("s-qa-7"), h2("s-qa-7", c14, false, ts))) == ua::Verdict::Invalid);
    const std::string c15 = issue(store);
    check("check: another purpose's kid (eval) over the same message is refused",
          run(c15, 0, ts, testkeys::sign(g_table.key("s-eval-7"), h2("s-eval-7", c15, false, ts))) == ua::Verdict::Invalid);
    const auto stranger = testkeys::make("s-client-8", pqc::Purpose::Client);
    const std::string c16 = issue(store);
    check("check: a client kid that is not in the table is refused",
          run(c16, 0, ts, testkeys::sign(stranger, h2("s-client-8", c16, false, ts))) == ua::Verdict::Invalid);
    const std::string c17 = issue(store);
    check("check: a token over another challenge is refused",
          run(c17, 0, ts, testkeys::sign(client, h2(CLIENT_KID, std::string(64, 'b'), false, ts))) == ua::Verdict::Invalid);
    const std::string c18 = issue(store);
    check("check: a token over another timestamp is refused",
          run(c18, 0, ts, testkeys::sign(client, h2(CLIENT_KID, c18, false, utc(now - 5)))) == ua::Verdict::Invalid);
    for (const std::int64_t off : { -601LL, 601LL }) {
        const std::string c = issue(store), t = utc(now + off);
        check("check: a timestamp " + std::to_string(off) + " s from now is stale",
              run(c, 0, t, testkeys::sign(client, h2(CLIENT_KID, c, false, t))) == ua::Verdict::Stale);
    }
    const std::string c19 = issue(store);
    check("check: a non-canonical timestamp is malformed",
          run(c19, 0, ts.substr(0, 10) + " " + ts.substr(11), testkeys::sign(client, h2(CLIENT_KID, c19, false, ts))) ==
              ua::Verdict::Malformed);
    const std::string c20 = issue(store);
    check("check: a token that is not vh1 grammar is malformed", run(c20, 0, ts, "vh1.s-client-7.x.y") == ua::Verdict::Malformed);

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
    const std::string real = ua::issue_challenge();
    check("real table: a test key's authorization for a live process challenge is refused by the shipped check",
          ua::check(real, 0, ts, testkeys::sign(client, h2(CLIENT_KID, real, false, ts))) == ua::Verdict::Invalid);
}

// ------------------------------------------------------------- the parse ----

static void parse_tests() {
    auto p = [](const std::string& s) { return br::parse_uninstall_delete_data(s); };
    check("parse: false", p("{\"type\":\"uninstall\",\"delete_data\":false}") == 0);
    check("parse: true", p("{\"type\":\"uninstall\",\"delete_data\":true}") == 1);
    check("parse: true before another member", p("{\"delete_data\":true,\"x\":1}") == 1);
    check("parse: spaces around the colon", p("{\"delete_data\" : true }") == 1);
    check("parse: absent is malformed (never a silent default)", p("{\"type\":\"uninstall\"}") == -1);
    check("parse: duplicated (false then true) is malformed", p("{\"delete_data\":false,\"delete_data\":true}") == -1);
    check("parse: the key text appearing again as another member's value is malformed (counted, fail closed)",
          p("{\"x\":\"delete_data\",\"delete_data\":false}") == -1);
    check("parse: an escaped mention inside a string is not the key (one real key: read)",
          p("{\"delete_data\":false,\"pad\":\"\\\"delete_data\\\"\"}") == 0);
    check("parse: trueX is malformed", p("{\"delete_data\":trueX}") == -1);
    check("parse: \"true\" as a string is malformed", p("{\"delete_data\":\"true\"}") == -1);
    check("parse: 1 is malformed", p("{\"delete_data\":1}") == -1);
    check("parse: a value at the very end with no boundary is malformed", p("{\"delete_data\":true") == -1);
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

// The page's challenge frame (v1_mvp_site src/client/uninstallFrame.ts,
// uninstallChallengeFrame): type, challenge, timestamp, hybrid_signature,
// delete_data.
static std::string challenge_frame(const std::string& c, const std::string& ts, const std::string& hybrid,
                                   const std::string& delete_text, const std::string& extra = "") {
    std::string f = "{\"type\":\"uninstall\",\"challenge\":\"" + c + "\",\"timestamp\":\"" + ts + "\"";
    if (!hybrid.empty()) f += ",\"hybrid_signature\":\"" + hybrid + "\"";
    f += extra;
    f += ",\"delete_data\":" + delete_text + "}";
    return f;
}
// The older .h1 frame an older page sends (nonce, legacy signature, token).
static std::string h1_frame(const std::string& nonce, const std::string& ts, const std::string& hybrid) {
    return "{\"type\":\"uninstall\",\"nonce\":\"" + nonce + "\",\"timestamp\":\"" + ts + "\",\"signature\":\"" +
           std::string(128, 'e') + "\",\"hybrid_signature\":\"" + hybrid + "\",\"delete_data\":false}";
}

static std::atomic<int> g_uninstalls{ 0 };
static std::atomic<int> g_last_delete{ -1 };

// The bridge answers uninstall_started BEFORE it calls on_uninstall (on its
// own thread), so a started uninstall is awaited, briefly.
static bool uninstalls_reach(int n) {
    for (int i = 0; i < 200 && g_uninstalls.load() < n; ++i) Sleep(10);
    return g_uninstalls.load() == n;
}

// The challenge the bridge issues on this connection ("" = refused).
static std::string ask_challenge(Conn& conn) {
    const std::string a = answer(conn, 0x1, "{\"type\":\"uninstall_challenge\"}");
    const std::string head = "{\"type\":\"uninstall_challenge\",\"challenge\":\"";
    if (a.rfind(head, 0) != 0 || a.size() != head.size() + 64 + 2) return "";
    return a.substr(head.size(), 64);
}

static void bridge_tests() {
    const std::string page = lp::kSiteOrigins[0];
    check("bridge: precondition, the page origin is this build's site", br::origin_allowed(page));
    ua::ChallengeStore store;
    br::g_callbacks.uninstall_challenge = [&store]() { return ua::issue_in(store, ua::mono_seconds()); };
    br::g_callbacks.uninstall_authorized = [&store](const std::string& c, int del, const std::string& t, const std::string& h) {
        return ua::check_in(g_table.data(), g_table.size(), c, del, t, h, static_cast<std::int64_t>(time(nullptr)),
                            ua::mono_seconds(), store) == ua::Verdict::Accepted;
    };
    br::g_callbacks.on_uninstall = [](bool delete_data) {
        ++g_uninstalls;
        g_last_delete.store(delete_data ? 1 : 0);
    };
    const auto& client = g_table.key(CLIENT_KID);
    const auto now_ts = []() { return utc(static_cast<std::int64_t>(time(nullptr))); };
    auto sign_for = [&](const std::string& c, bool del, const std::string& ts) {
        return testkeys::sign(client, h2(CLIENT_KID, c, del, ts));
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
    check("bridge: a 4097-byte page frame of an unknown type closes the connection", dropped(page, 0x1, padded("nonesuch", 4097)));
    check("bridge: a 4097-byte page uninstall_local frame closes the connection", dropped(page, 0x1, padded("uninstall_local", 4097)));
    check("bridge: a 4097-byte page uninstall_challenge frame closes the connection",
          dropped(page, 0x1, padded("uninstall_challenge", 4097)));
    check("bridge: a 4097-byte page ping closes the connection", dropped(page, 0x9, std::string(4097, 'p')));
    check("bridge: a 4097-byte page binary frame that says uninstall closes the connection",
          dropped(page, 0x2, padded("uninstall", 4097)));
    check("bridge: a page frame whose first type is not uninstall closes the connection",
          dropped(page, 0x1, "{\"type\":\"status\",\"x\":{\"type\":\"uninstall\"}," + padded("x", 4200).substr(1)));

    {
        Conn conn;
        check("bridge: page connection opens (uninstall)", open_conn(conn, page));
        const std::string c1 = ask_challenge(conn);
        check("bridge: a page gets a 64-hex challenge", ua::is_challenge_grammar(c1));
        const std::string ts1 = now_ts();
        const std::string frame = challenge_frame(c1, ts1, sign_for(c1, false, ts1), "false");
        check("bridge: the challenge frame is over 4096 bytes and within kMaxUninstallFrameBytes (" +
                  std::to_string(frame.size()) + " <= " + std::to_string(br::kMaxUninstallFrameBytes) + ")",
              frame.size() > br::kMaxFrameBytes && frame.size() <= br::kMaxUninstallFrameBytes);
        const std::string longest = "vh1.s-client-9999." + std::string(pqc::kEd25519SigB64, 'A') + "." +
                                    std::string(pqc::kMlDsa65SigB64, 'A');
        check("bridge: ...even with the longest client kid and delete_data:false",
              challenge_frame(c1, ts1, longest, "false").size() <= br::kMaxUninstallFrameBytes);
        g_uninstalls = 0;
        check("bridge: a verified keep frame starts the uninstall keeping data",
              answer(conn, 0x1, frame) == "{\"type\":\"uninstall_started\"}" && uninstalls_reach(1) && g_last_delete == 0);
        check("bridge: the same frame again (replay) answers error, the connection stays",
              answer(conn, 0x1, frame) == "{\"type\":\"error\"}" && g_uninstalls == 1);

        // A keep authorization can never delete.
        const std::string c2 = ask_challenge(conn);
        const std::string ts2 = now_ts();
        check("bridge: a keep authorization sent with delete_data:true answers error and deletes nothing",
              answer(conn, 0x1, challenge_frame(c2, ts2, sign_for(c2, false, ts2), "true")) == "{\"type\":\"error\"}" &&
                  g_uninstalls == 1 && g_last_delete == 0);
        check("bridge: ...and its challenge is consumed (the matching keep frame is now refused too)",
              answer(conn, 0x1, challenge_frame(c2, ts2, sign_for(c2, false, ts2), "false")) == "{\"type\":\"error\"}" &&
                  g_uninstalls == 1);
        const std::string c3 = ask_challenge(conn);
        const std::string ts3 = now_ts();
        check("bridge: a keep authorization with a duplicated delete_data (false, then true) answers error",
              answer(conn, 0x1, challenge_frame(c3, ts3, sign_for(c3, false, ts3), "false", ",\"delete_data\":true")) ==
                      "{\"type\":\"error\"}" && g_uninstalls == 1 && g_last_delete == 0);
        const std::string c4 = ask_challenge(conn);
        const std::string ts4 = now_ts();
        check("bridge: a frame with no delete_data answers error (no silent default)",
              answer(conn, 0x1, "{\"type\":\"uninstall\",\"challenge\":\"" + c4 + "\",\"timestamp\":\"" + ts4 +
                                    "\",\"hybrid_signature\":\"" + sign_for(c4, false, ts4) + "\"}") ==
                      "{\"type\":\"error\"}" && g_uninstalls == 1);

        // No downgrade: the older forms are refused.
        const std::string nonce = std::string(32, 'c');
        check("bridge: an older .h1 frame (no challenge) answers error",
              answer(conn, 0x1, h1_frame(nonce, now_ts(), testkeys::sign(client, "virule-client-uninstall.h1|" + CLIENT_KID + "|" + nonce + "|" + now_ts()))) ==
                      "{\"type\":\"error\"}" && g_uninstalls == 1);
        check("bridge: a legacy-only frame answers error",
              answer(conn, 0x1, "{\"type\":\"uninstall\",\"nonce\":\"" + nonce + "\",\"timestamp\":\"" + now_ts() +
                                    "\",\"signature\":\"" + std::string(128, 'e') + "\",\"delete_data\":false}") ==
                      "{\"type\":\"error\"}" && g_uninstalls == 1);
        const std::string c5 = ask_challenge(conn);
        const std::string ts5 = now_ts();
        const std::string tok5 = sign_for(c5, true, ts5);
        check("bridge: a tampered token answers error",
              answer(conn, 0x1, challenge_frame(c5, ts5, flip(tok5, tok5.size() - 7), "true")) == "{\"type\":\"error\"}" &&
                  g_uninstalls == 1);
        const std::string c6 = ask_challenge(conn);
        const std::string ts6 = now_ts();
        check("bridge: a wrong-purpose (qa) token answers error",
              answer(conn, 0x1, challenge_frame(c6, ts6, testkeys::sign(g_table.key("s-qa-7"), h2("s-qa-7", c6, true, ts6)), "true")) ==
                      "{\"type\":\"error\"}" && g_uninstalls == 1);
        const std::string c7 = ask_challenge(conn);
        const std::string ts7 = now_ts();
        check("bridge: a verified delete frame starts the uninstall deleting data",
              answer(conn, 0x1, challenge_frame(c7, ts7, sign_for(c7, true, ts7), "true")) == "{\"type\":\"uninstall_started\"}" &&
                  uninstalls_reach(2) && g_last_delete == 1);
        // Exactly at the bound is admitted.
        const std::string c8 = ask_challenge(conn);
        const std::string ts8 = now_ts();
        const std::string tok8 = sign_for(c8, false, ts8);
        const std::string base = challenge_frame(c8, ts8, tok8, "false", ",\"pad\":\"\"");
        const std::string at_bound = challenge_frame(c8, ts8, tok8, "false",
            ",\"pad\":\"" + std::string(br::kMaxUninstallFrameBytes - base.size(), 'x') + "\"");
        check("bridge: a challenge frame of exactly kMaxUninstallFrameBytes is admitted",
              at_bound.size() == br::kMaxUninstallFrameBytes &&
                  answer(conn, 0x1, at_bound) == "{\"type\":\"uninstall_started\"}" && uninstalls_reach(3));
        close_conn(conn);
    }
    {
        // Another connection cannot use a challenge another connection consumed.
        Conn a, b;
        check("bridge: two page connections open", open_conn(a, page) && open_conn(b, page));
        const std::string c = ask_challenge(a);
        const std::string ts = now_ts();
        const std::string f = challenge_frame(c, ts, sign_for(c, false, ts), "false");
        g_uninstalls = 0;
        const std::string ra = answer(a, 0x1, f);
        const std::string rb = answer(b, 0x1, f);
        check("bridge: the same frame on two connections: exactly one starts the uninstall",
              (ra == "{\"type\":\"uninstall_started\"}") != (rb == "{\"type\":\"uninstall_started\"}") && uninstalls_reach(1));
        close_conn(a);
        close_conn(b);
    }
    {
        Conn conn;
        check("bridge: page connection opens (bound)", open_conn(conn, page));
        const std::string c = ask_challenge(conn);
        const std::string ts = now_ts();
        const std::string tok = sign_for(c, false, ts);
        const std::string base = challenge_frame(c, ts, tok, "false", ",\"pad\":\"\"");
        const std::string over = challenge_frame(c, ts, tok, "false",
            ",\"pad\":\"" + std::string(br::kMaxUninstallFrameBytes + 1 - base.size(), 'x') + "\"");
        close_conn(conn);
        g_uninstalls = 0;
        check("bridge: a challenge frame one byte over kMaxUninstallFrameBytes closes the connection",
              over.size() == br::kMaxUninstallFrameBytes + 1 && dropped(page, 0x1, over) && g_uninstalls == 0);
    }
    {
        // Nothing wired = refused (fail closed): Virule-Setup's case.
        auto saved_check = br::g_callbacks.uninstall_authorized;
        auto saved_issue = br::g_callbacks.uninstall_challenge;
        Conn conn;
        check("bridge: page connection opens (unwired)", open_conn(conn, page));
        const std::string c = ask_challenge(conn);
        br::g_callbacks.uninstall_challenge = nullptr;
        check("bridge: with no challenge source wired, uninstall_challenge answers error",
              answer(conn, 0x1, "{\"type\":\"uninstall_challenge\"}") == "{\"type\":\"error\"}");
        br::g_callbacks.uninstall_authorized = nullptr;
        const std::string ts = now_ts();
        g_uninstalls = 0;
        check("bridge: with no authorization check wired, a valid frame answers error",
              answer(conn, 0x1, challenge_frame(c, ts, sign_for(c, false, ts), "false")) == "{\"type\":\"error\"}" &&
                  g_uninstalls == 0);
        close_conn(conn);
        br::g_callbacks.uninstall_authorized = saved_check;
        br::g_callbacks.uninstall_challenge = saved_issue;
    }
    {
        // A LOCAL control connection keeps its own bound, gets no challenge
        // and never takes a page uninstall.
        Conn conn;
        check("bridge: local connection opens", open_conn(conn, ""));
        check("bridge: a 5000-byte local frame is handled as before (local bound)",
              answer(conn, 0x1, padded("nonesuch", 5000)) == "{\"type\":\"error\"}");
        check("bridge: a local connection gets no challenge (page only)",
              answer(conn, 0x1, "{\"type\":\"uninstall_challenge\"}") == "{\"type\":\"error\"}");
        Conn pg;
        (void)open_conn(pg, page);
        const std::string c = ask_challenge(pg);
        close_conn(pg);
        const std::string ts = now_ts();
        g_uninstalls = 0;
        check("bridge: a local connection's uninstall frame answers error (page only, unchanged)",
              answer(conn, 0x1, challenge_frame(c, ts, sign_for(c, false, ts), "false")) == "{\"type\":\"error\"}" &&
                  g_uninstalls == 0);
        close_conn(conn);
    }
    const std::string status = br::build_status_message("null");
    check("bridge: the status answer lists the uninstall_c1 capability",
          status.find("\"capabilities\":[\"qa\",\"admin\",\"uninstall\",\"uninstall_c1\"]") != std::string::npos);
    check("bridge: ...and no longer uninstall_h1", status.find("uninstall_h1") == std::string::npos);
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
    parse_tests();
    bridge_tests();

    WSACleanup();
    std::error_code ec;
    fs::remove_all(sandbox, ec);
    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
