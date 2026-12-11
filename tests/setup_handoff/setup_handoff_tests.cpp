// SETUP'S HANDOFF LISTENER: THIS WINDOWS USER ONLY, EXCLUSIVE BIND (audit
// LA-5, 2026-12-11; setup/handoff_listener.hpp). Built TWICE by
// tests\setup_handoff\run_tests.bat, as a production build and as a staging
// build: the listener source has no environment branch, so both prove it.
//
//   THE REAL LISTENER (open_listener + accept_loop + serve_connection, the
//   functions Setup runs, over an EPHEMERAL 127.0.0.1 port; never 47613, no
//   Setup and no client started):
//   - a same-user page (this process, an allowed site Origin) gets the hello,
//     hands over a QA_ACCEPT envelope, is answered handoff_accepted, and the
//     envelope is kept;
//   - a duplicate is acknowledged and the first envelope holds;
//   - a connection with no Origin is dropped before the hello;
//   - EXCLUSIVE BIND: while the listener holds its port, no other socket can
//     bind 127.0.0.1:port, with or without SO_REUSEADDR;
//   - FAIL CLOSED: a peer whose connection is gone before the check (no
//     ESTABLISHED row) is refused by serve_connection: nothing is read and
//     no hello is sent. A real other-user peer cannot be made from one
//     process; tests\loopback_peer proves check_peer refuses other users'
//     processes (dwm.exe, winlogon.exe ...), and this is the same call.
//
// The process's LOCALAPPDATA and USERPROFILE point at a fresh %TEMP% sandbox
// (Setup's log is written there), removed at the end.

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <cstdio>
#include <filesystem>
#include <string>

#include "setup/handoff_listener.hpp"

namespace fs = std::filesystem;
namespace sh = vclient::setup_handoff;
namespace br = vclient::bridge;

static int g_pass = 0, g_fail = 0;
static void check(const char* what, bool ok) {
    if (ok) { ++g_pass; std::printf("  ok   %s\n", what); }
    else    { ++g_fail; std::printf("  FAIL %s\n", what); }
}

static unsigned short port_of(SOCKET s) {
    sockaddr_in a{};
    int len = sizeof(a);
    if (getsockname(s, (sockaddr*)&a, &len) != 0) return 0;
    return ntohs(a.sin_port);
}

static SOCKET connect_to(unsigned short port) {
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (c == INVALID_SOCKET) return c;
    DWORD timeout = 3000;
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout));
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    if (connect(c, (sockaddr*)&a, sizeof(a)) != 0) { closesocket(c); return INVALID_SOCKET; }
    return c;
}

// Client side of the WebSocket handshake; true when 101 arrives.
static bool handshake(SOCKET c, unsigned short port, const std::string& origin) {
    std::string req = "GET /handoff HTTP/1.1\r\nHost: 127.0.0.1:" + std::to_string(port) +
        "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n";
    if (!origin.empty()) req += "Origin: " + origin + "\r\n";
    req += "\r\n";
    if (!br::send_all(c, req.data(), req.size())) return false;
    std::string resp;
    while (resp.find("\r\n\r\n") == std::string::npos) {
        char buf[512];
        const int r = recv(c, buf, sizeof(buf), 0);
        if (r <= 0) return false;
        resp.append(buf, (size_t)r);
    }
    return resp.rfind("HTTP/1.1 101", 0) == 0;
}

// One unmasked server text frame (the listener's frames are small).
static bool read_text(SOCKET c, std::string& out) {
    unsigned char h[2];
    if (!br::recv_exact(c, h, 2)) return false;
    size_t len = h[1] & 0x7F;
    if (len == 126) {
        unsigned char e[2];
        if (!br::recv_exact(c, e, 2)) return false;
        len = ((size_t)e[0] << 8) | e[1];
    } else if (len == 127) {
        return false;
    }
    out.assign(len, '\0');
    return len == 0 || br::recv_exact(c, (unsigned char*)out.data(), len);
}

// One masked client text frame.
static bool send_text(SOCKET c, const std::string& payload) {
    const unsigned char fin_text = 0x81, masked = 0x80;
    std::string f;
    f += (char)fin_text;
    if (payload.size() < 126) {
        f += (char)(masked | (unsigned char)payload.size());
    } else {
        f += (char)(masked | 126u);
        f += (char)((payload.size() >> 8) & 0xFF);
        f += (char)(payload.size() & 0xFF);
    }
    const unsigned char mask[4] = { 0x11, 0x22, 0x33, 0x44 };
    f.append((const char*)mask, 4);
    for (size_t i = 0; i < payload.size(); ++i) f += (char)(payload[i] ^ mask[i & 3]);
    return br::send_all(c, f.data(), f.size());
}

static DWORD WINAPI accept_thread(LPVOID p) {
    sh::accept_loop((SOCKET)(ULONG_PTR)p);
    return 0;
}

static bool bind_probe(unsigned short port, bool reuse) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return false;
    if (reuse) {
        BOOL on = TRUE;
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char*)&on, sizeof(on));
    }
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    const bool bound = bind(s, (sockaddr*)&a, sizeof(a)) == 0;
    closesocket(s);
    return bound;
}

static void real_listener() {
    std::printf("-- the real listener on an ephemeral port\n");
    const SOCKET l = sh::open_listener(0);
    check("open_listener binds 127.0.0.1 with SO_EXCLUSIVEADDRUSE", l != INVALID_SOCKET);
    if (l == INVALID_SOCKET) return;
    const unsigned short port = port_of(l);
    sh::g_listener.store(l);
    HANDLE t = CreateThread(nullptr, 0, accept_thread, (LPVOID)(ULONG_PTR)l, 0, nullptr);

    // EXCLUSIVE BIND: nobody else binds the address while Setup holds it.
    check("exclusive: a plain bind of the held address fails", !bind_probe(port, false));
    check("exclusive: an SO_REUSEADDR bind of the held address fails", !bind_probe(port, true));

    const std::string origin = virule::core::launch_policy::kSiteOrigins[0];
    const std::string envelope =
        "{\"type\":\"handoff\",\"v\":1,\"op\":\"QA_ACCEPT\",\"token\":\"" + std::string(32, 'A') +
        "\",\"game\":\"Test\"}";

    // A same-user page.
    {
        SOCKET c = connect_to(port);
        std::string hello, answer;
        const bool up = c != INVALID_SOCKET && handshake(c, port, origin);
        check("same user: the page's handshake is accepted", up);
        check("same user: the hello arrives", up && read_text(c, hello) && hello == "{\"virule_setup\":1,\"v\":1}");
        check("same user: the envelope is accepted",
              up && send_text(c, envelope) && read_text(c, answer) && answer == "{\"type\":\"handoff_accepted\"}");
        if (c != INVALID_SOCKET) closesocket(c);
        const sh::Envelope kept = sh::snapshot();
        check("same user: the envelope is kept (QA_ACCEPT, token)",
              kept.present && kept.op == "QA_ACCEPT" && kept.token == std::string(32, 'A'));
    }
    // A duplicate: acknowledged, the first holds.
    {
        SOCKET c = connect_to(port);
        std::string hello, answer;
        const std::string other =
            "{\"type\":\"handoff\",\"v\":1,\"op\":\"QA_ACCEPT\",\"token\":\"" + std::string(32, 'B') + "\"}";
        const bool up = c != INVALID_SOCKET && handshake(c, port, origin) && read_text(c, hello);
        check("duplicate: acknowledged",
              up && send_text(c, other) && read_text(c, answer) && answer == "{\"type\":\"handoff_accepted\"}");
        if (c != INVALID_SOCKET) closesocket(c);
        check("duplicate: the first envelope holds", sh::snapshot().token == std::string(32, 'A'));
    }
    // No Origin: dropped before the hello.
    {
        SOCKET c = connect_to(port);
        check("no Origin: no handshake", c != INVALID_SOCKET && !handshake(c, port, ""));
        if (c != INVALID_SOCKET) closesocket(c);
    }

    sh::stop();
    if (t) { WaitForSingleObject(t, 3000); CloseHandle(t); }
    check("stop: the port is free again", bind_probe(port, false));
}

// FAIL CLOSED: the peer's connection is gone before the check. A bare
// listener (no accept loop) accepts the connection after the connector has
// closed, then hands it to serve_connection; nothing may be sent to it.
static void gone_peer_refused() {
    std::printf("-- fail closed: a peer that cannot be identified is refused\n");
    const SOCKET l = sh::open_listener(0);
    if (l == INVALID_SOCKET) { check("listener", false); return; }
    const unsigned short port = port_of(l);
    SOCKET c = connect_to(port);
    SOCKET a = c != INVALID_SOCKET ? accept(l, nullptr, nullptr) : INVALID_SOCKET;
    check("connection accepted", a != INVALID_SOCKET);
    if (c != INVALID_SOCKET) closesocket(c); // the peer goes away
    Sleep(200);
    if (a != INVALID_SOCKET) {
        const vclient::loopback_peer::Result r = vclient::loopback_peer::check_peer(a);
        std::printf("  verdict for a gone peer: %s (pid %u)\n", r.why, r.pid);
        check("a gone peer is not read as same user", r.verdict != vclient::loopback_peer::Verdict::same_user);
        // serve_connection on it: refused, closes the socket, sends nothing
        // (handle_connection would block in recv for 10 s; this returns now).
        const ULONGLONG t0 = GetTickCount64();
        sh::serve_connection(a);
        check("serve_connection refuses it at once (no read, no hello)", GetTickCount64() - t0 < 2000);
    }
    closesocket(l);
}

int main() {
    wchar_t tmp[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmp);
    const fs::path sandbox = fs::path(tmp) / (L"virule-setup-handoff-test-" + std::to_wstring(GetCurrentProcessId()));
    fs::create_directories(sandbox / L"Local");
    SetEnvironmentVariableW(L"LOCALAPPDATA", (sandbox / L"Local").c_str());
    SetEnvironmentVariableW(L"USERPROFILE", sandbox.c_str());
    _wputenv_s(L"LOCALAPPDATA", (sandbox / L"Local").c_str());
    _wputenv_s(L"USERPROFILE", sandbox.c_str());

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) { std::printf("WSAStartup failed\n"); return 1; }
    real_listener();
    gone_peer_refused();
    WSACleanup();

    std::error_code ec;
    fs::remove_all(sandbox, ec);
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
