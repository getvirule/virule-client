#pragma once
// HTTP helpers for the VIRULE services: the HTTPS POST ported from the
// product's press_key_service::detail::https_post_json, the bounded GET used
// to fetch release manifests and binaries from the GitHub release-asset URLs
// (an https -> https redirect to GitHub's CDN, which the redirect policy
// follows), the streamed and ranged downloads, and the account service's
// requests. Every response is size-capped by the caller; nothing here logs.
//
// TRANSPORT (docs/specs/post-quantum-cryptography.md section 8). The Client
// and the Service run every helper over VIRULE's hybrid post-quantum
// transport, virule/core/net/hybrid_https.hpp (vendored byte-identical from
// v2_mvp): libcurl + OpenSSL 3.5, one ClientHello offering X25519MLKEM768
// first with no classical retry, the certificate decided inside the
// handshake by the Windows chain engine and SSL policy (as WinHTTP did),
// the WinHTTP default proxy configuration, WinHTTP's redirect policy,
// escaping and timeouts. Each helper keeps its signature, caps and status
// contract exactly.
//
// THE SETUP KEEPS WINHTTP. Virule-Setup is the permanent signed Setup's
// source; setup/virule_setup.vcxproj (and nothing else) defines
// VIRULE_SETUP_WINHTTP_TRANSPORT, which selects shared/http_client_winhttp.hpp,
// the pre-migration WinHTTP helpers verbatim. Nothing falls back silently: a
// build without the define compiles the transport, which does not link
// without libcurl (VirulePqcNative=curl, third_party/pqc_native).

#if defined(VIRULE_SETUP_WINHTTP_TRANSPORT)
#include "shared/http_client_winhttp.hpp"
#else

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <string>

#include "virule/core/net/hybrid_https.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")
#endif

namespace vclient::http {

namespace net = virule::core::net;

// WinHttpSetTimeouts' four values (resolve, connect, send, receive, in ms),
// with WinHTTP's meaning (net::Timeouts). Defaults are the manifest check's
// posture; the evidence test transport (shared/evidence_queue.hpp) passes
// shorter ones.
struct Timeouts {
    int resolve_ms = 10000;
    int connect_ms = 10000;
    int send_ms = 15000;
    int receive_ms = 30000;
};

namespace detail {

inline net::Request make_request(const wchar_t* method, const wchar_t* host, unsigned short port,
                                 bool secure, const std::wstring& path, const wchar_t* agent,
                                 int resolve_ms, int connect_ms, int send_ms, int receive_ms) {
    net::Request rq;
    rq.method = method;
    rq.host = host;
    rq.port = port;
    rq.secure = secure;
    rq.path = path;
    rq.user_agent = agent;
    rq.timeouts = net::Timeouts{resolve_ms, connect_ms, send_ms, receive_ms};
    return rq;
}

} // namespace detail

// The calling thread's most recent handshake, for a line that already logs
// an outcome ("; tls=TLSv1.3 X25519MLKEM768"); empty when none completed.
// Never a secret.
inline std::string tls_note() {
    const net::Handshake h = net::last_handshake();
    if (h.tls_version.empty()) return std::string();
    return "; tls=" + h.tls_version + " " + h.tls_group;
}

// POST JSON to https://<host><path>. True once a status line arrived; a body
// past 16 KB is cut at the cap.
inline bool https_post_json(const wchar_t* host, const wchar_t* path, const std::string& body,
                            unsigned long& status_out, std::string& body_out) {
    status_out = 0;
    body_out.clear();
    net::Request rq = detail::make_request(L"POST", host, 443, true, path, L"ViruleClient/1.0",
                                           5000, 5000, 15000, 20000);
    rq.headers = L"Content-Type: application/json\r\n";
    rq.body = &body;
    net::Response rs;
    net::perform(rq, rs, [&](const char* data, size_t n) {
        if (body_out.size() + n > 16 * 1024) return false;
        body_out.append(data, n);
        return true;
    });
    if (!rs.received) return false;
    status_out = rs.status;
    return true;
}

// Bounded GET. `max_bytes` is a hard cap the caller derives from a trusted
// expectation (the manifest cap, or the manifest's own declared size for the
// binary); a response that runs past it fails rather than truncates, so a
// caller can never mistake a clipped body for a complete one. `secure`
// exists only for the development seam (--manifest-url= against a local
// server); production callers always pass true.
inline bool http_get(const wchar_t* host, unsigned short port, bool secure,
                     const wchar_t* path, size_t max_bytes,
                     unsigned long& status_out, std::string& body_out) {
    status_out = 0;
    body_out.clear();
    if (max_bytes > 0) body_out.reserve(max_bytes < (1u << 20) ? max_bytes : (1u << 20));
    const net::Request rq = detail::make_request(L"GET", host, port, secure, path, L"ViruleSetup/1.0",
                                                 10000, 10000, 15000, 30000);
    bool overflow = false;
    net::Response rs;
    net::perform(rq, rs, [&](const char* data, size_t n) {
        if (body_out.size() + n > max_bytes) {
            overflow = true;
            return false;
        }
        body_out.append(data, n);
        return true;
    });
    if (rs.received) status_out = rs.status;
    if (overflow) {
        body_out.clear();
        return false;
    }
    return rs.received;
}

// Bounded JSON POST to an explicit host/port, the POST twin of http_get: the
// Admin manifest check uses it when it carries pending usage batches
// (shared/usage_checkin.hpp), and `port`/`secure` exist for the same
// development seam. Same failure contract as http_get, which is what the
// update-health record relies on: `status_out` is 0 exactly when NO HTTP
// response was received (DNS, connect, TLS, timeout), and non-zero for any
// answer the service gave, whatever its status.
inline bool http_post_json(const wchar_t* host, unsigned short port, bool secure,
                           const wchar_t* path, const std::string& body,
                           size_t max_bytes, unsigned long& status_out,
                           std::string& body_out,
                           const Timeouts& timeouts = Timeouts{}) {
    status_out = 0;
    body_out.clear();
    net::Request rq = detail::make_request(L"POST", host, port, secure, path, L"ViruleClient/1.0",
                                           timeouts.resolve_ms, timeouts.connect_ms,
                                           timeouts.send_ms, timeouts.receive_ms);
    rq.headers = L"Content-Type: application/json\r\n";
    rq.body = &body;
    bool overflow = false;
    net::Response rs;
    net::perform(rq, rs, [&](const char* data, size_t n) {
        if (body_out.size() + n > max_bytes) {
            overflow = true;
            return false;
        }
        body_out.append(data, n);
        return true;
    });
    if (rs.received) status_out = rs.status;
    if (overflow) {
        body_out.clear();
        return false;
    }
    return rs.received;
}

// A parsed http(s) URL for the development seams (--self-manifest-url= /
// --admin-manifest-url= against a local server). Production paths never
// need this: their hosts and paths are pinned constants.
struct Url {
    bool secure = true;
    std::wstring host;
    unsigned short port = 443;
    std::wstring path = L"/";
};

inline bool parse_url(const std::wstring& s, Url& out) {
    std::wstring rest;
    if (s.rfind(L"https://", 0) == 0) {
        out.secure = true;
        out.port = 443;
        rest = s.substr(8);
    } else if (s.rfind(L"http://", 0) == 0) {
        out.secure = false;
        out.port = 80;
        rest = s.substr(7);
    } else {
        return false;
    }
    const size_t slash = rest.find(L'/');
    std::wstring authority = slash == std::wstring::npos ? rest : rest.substr(0, slash);
    out.path = slash == std::wstring::npos ? L"/" : rest.substr(slash);
    const size_t colon = authority.find(L':');
    if (colon != std::wstring::npos) {
        unsigned long port = 0;
        for (size_t i = colon + 1; i < authority.size(); ++i) {
            const wchar_t c = authority[i];
            if (c < L'0' || c > L'9') return false;
            port = port * 10 + (unsigned long)(c - L'0');
            if (port > 65535) return false;
        }
        if (port == 0) return false;
        out.port = (unsigned short)port;
        authority = authority.substr(0, colon);
    }
    if (authority.empty()) return false;
    out.host = authority;
    return true;
}

// GET https://<host>/<path> - the production form.
inline bool https_get(const wchar_t* host, const wchar_t* path, size_t max_bytes,
                      unsigned long& status_out, std::string& body_out) {
    return http_get(host, 443, true, path, max_bytes, status_out, body_out);
}

// Streamed GET to a file with incremental SHA-256, for payloads far too
// large to buffer (the Admin package). Same posture as http_get: the hard
// cap comes from a trusted expectation (the manifest's declared size), and
// running past it FAILS rather than truncates. The target file is written
// fresh and removed on any failure. `on_progress` (may be empty) is invoked
// per chunk so a long download can keep the process's activity clock alive;
// returning false ABORTS the download (an explicit uninstall cancelling an
// in-flight update must never wait out a 300MB transfer), which counts as
// failure and removes the partial file. The body is read only for a 200.
inline bool https_get_to_file(const wchar_t* host, const wchar_t* path,
                              unsigned long long max_bytes,
                              const std::filesystem::path& target,
                              unsigned long& status_out,
                              unsigned long long& size_out,
                              std::string& sha256_out,
                              const std::function<bool()>& on_progress) {
    status_out = 0;
    size_out = 0;
    sha256_out.clear();

    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) {
        return false;
    }
    BCRYPT_HASH_HANDLE hash = nullptr;
    if (BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) != 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }

    bool ok = false;
    bool failed = false;
    {
        std::ofstream out(target, std::ios::binary | std::ios::trunc);
        if (!out) {
            failed = true;
        } else {
            // A large download over a slow link needs a patient receive
            // timeout per read, not per transfer.
            const net::Request rq = detail::make_request(L"GET", host, 443, true, path, L"ViruleClient/1.0",
                                                         10000, 10000, 30000, 60000);
            net::Response rs;
            net::perform(rq, rs,
                [&](const char* data, size_t n) {
                    if (size_out + n > max_bytes) { failed = true; return false; }
                    if (!out.write(data, (std::streamsize)n).good()) { failed = true; return false; }
                    if (BCryptHashData(hash, (PUCHAR)data, (ULONG)n, 0) != 0) { failed = true; return false; }
                    size_out += n;
                    if (on_progress && !on_progress()) { failed = true; return false; }  // cancelled
                    return true;
                },
                [](const net::Response& r) { return r.status == 200; });
            if (rs.received) {
                status_out = rs.status;
                ok = (rs.status == 200);
            }
        }
    }

    unsigned char digest[32];
    const bool hash_ok = BCryptFinishHash(hash, digest, sizeof(digest), 0) == 0;
    BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(alg, 0);

    if (!ok || failed || !hash_ok) {
        std::error_code ec;
        std::filesystem::remove(target, ec);
        return false;
    }
    static const char* kHex = "0123456789abcdef";
    sha256_out.resize(64);
    for (size_t i = 0; i < 32; ++i) {
        sha256_out[i * 2 + 0] = kHex[(digest[i] >> 4) & 0xF];
        sha256_out[i * 2 + 1] = kHex[digest[i] & 0xF];
    }
    return true;
}

// One GET of a byte range appended to `out` (the evaluator's package
// download, client/transfers.hpp): caller-supplied headers (DPoP, Range),
// the 206 answer's bytes written as they arrive, `bytes_out` what was
// written, `status_out` 0 exactly when no HTTP response was received.
// `keep_going` false ABORTS the read (a pause, a stop); the caller keeps
// the file and resumes from its length. Nothing here logs. No redirects.
//
// THE WHOLE OBJECT (2026-10-22): `whole_length` > 0 says the caller asked
// for the WHOLE object from byte 0 (a received evidence file,
// client/evaluation_inbox.hpp) and also takes a 200 answer, but only when
// its Content-Length is exactly `whole_length`: a route that ignores Range
// then answers the same bytes. 0 (the default, the game package's chunked
// download) keeps requiring 206, so a 200 is never appended mid-file.
inline bool request_to_file(const wchar_t* host, unsigned short port, bool secure,
                            const std::wstring& path, const std::wstring& headers,
                            unsigned long long max_bytes, FILE* out,
                            unsigned long long& bytes_out, unsigned long& status_out,
                            const std::function<bool()>& keep_going,
                            unsigned long long whole_length = 0) {
    status_out = 0;
    bytes_out = 0;
    net::Request rq = detail::make_request(L"GET", host, port, secure, path, L"ViruleClient/1.0",
                                           10000, 10000, 30000, 60000);
    rq.headers = headers;
    rq.redirects = net::Redirects::Never;
    bool ok = false;
    bool failed = false;
    net::Response rs;
    net::perform(rq, rs,
        [&](const char* data, size_t n) {
            if (bytes_out + n > max_bytes) { failed = true; return false; }
            if (fwrite(data, 1, n, out) != n) { failed = true; return false; }
            bytes_out += n;
            if (keep_going && !keep_going()) { failed = true; return false; }
            return true;
        },
        [&](const net::Response& r) {
            ok = (r.status == 206);
            // Content-Length as a 64-bit number; absent (chunked) = refused.
            if (!ok && r.status == 200 && whole_length > 0 && r.content_length >= 0) {
                ok = (static_cast<unsigned long long>(r.content_length) == whole_length);
            }
            return ok;
        });
    if (rs.received) status_out = rs.status;
    return rs.received && ok && !failed;
}

// One bounded request with caller-supplied headers (the account service:
// form-encoded OAuth posts, DPoP proofs, Authorization: DPoP). Same failure
// contract as http_post_json: `status_out` is 0 exactly when NO HTTP
// response was received. The headers string is CRLF-terminated "Name: value" lines and
// never contains a secret that must not reach the wire; nothing here logs.
// No redirects are followed: an account endpoint never redirects, and a
// token request must never be replayed to another host.
inline bool request(const wchar_t* method, const wchar_t* host, unsigned short port, bool secure,
                    const std::wstring& path, const std::wstring& headers,
                    const std::string& body, size_t max_bytes,
                    unsigned long& status_out, std::string& body_out,
                    const Timeouts& timeouts = Timeouts{}) {
    status_out = 0;
    body_out.clear();
    net::Request rq = detail::make_request(method, host, port, secure, path, L"ViruleClient/1.0",
                                           timeouts.resolve_ms, timeouts.connect_ms,
                                           timeouts.send_ms, timeouts.receive_ms);
    rq.headers = headers;
    rq.body = &body;
    rq.redirects = net::Redirects::Never;
    bool overflow = false;
    net::Response rs;
    net::perform(rq, rs, [&](const char* data, size_t n) {
        if (body_out.size() + n > max_bytes) {
            overflow = true;
            return false;
        }
        body_out.append(data, n);
        return true;
    });
    if (rs.received) status_out = rs.status;
    if (overflow) {
        body_out.clear();
        return false;
    }
    return rs.received;
}

} // namespace vclient::http

#endif // VIRULE_SETUP_WINHTTP_TRANSPORT
