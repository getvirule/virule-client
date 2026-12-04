// THE SETUP'S HTTP HELPERS: the WinHTTP implementation, kept verbatim.
//
// Virule-Setup is the permanent signed Setup's source; its network path
// stays WinHTTP/Schannel (docs/specs/post-quantum-cryptography.md sections 8
// and 9: the permanent Setups are never re-cut). shared/http_client.hpp
// selects this file ONLY when VIRULE_SETUP_WINHTTP_TRANSPORT is defined,
// which setup/virule_setup.vcxproj alone defines; the Client and the Service
// use the hybrid post-quantum transport in shared/http_client.hpp. Below this
// banner the file is byte-identical to shared/http_client.hpp as it stood
// before the post-quantum migration (virule-client commit 1d57b81), so a
// Setup build compiles exactly the code it always compiled.

#pragma once
// HTTP helpers for the VIRULE services: the HTTPS POST ported from the
// product's press_key_service::detail::https_post_json (WinHTTP, TLS
// validation ON - the WinHTTP default - bounded response, the same timeout
// posture), plus the bounded GET Virule-Setup uses to fetch the release
// manifest and the client binary from the GitHub release-asset URLs (an
// https -> https redirect to GitHub's CDN, which WinHTTP's default
// redirect policy follows). Every response is size-capped by the caller;
// nothing here ever writes a file.

#include <filesystem>
#include <fstream>
#include <functional>
#include <string>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winhttp.h>
#include <bcrypt.h>
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "bcrypt.lib")
#endif

namespace vclient::http {

inline bool https_post_json(const wchar_t* host, const wchar_t* path, const std::string& body,
                            unsigned long& status_out, std::string& body_out) {
    status_out = 0;
    body_out.clear();
    HINTERNET hsession = WinHttpOpen(L"ViruleClient/1.0",
        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hsession) return false;
    WinHttpSetTimeouts(hsession, 5000, 5000, 15000, 20000);
    bool ok = false;
    HINTERNET hconnect = WinHttpConnect(hsession, host, INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (hconnect) {
        HINTERNET hrequest = WinHttpOpenRequest(hconnect, L"POST", path, nullptr,
            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
        if (hrequest) {
            static const wchar_t* kHeaders = L"Content-Type: application/json\r\n";
            if (WinHttpSendRequest(hrequest, kHeaders, static_cast<DWORD>(-1L),
                    const_cast<char*>(body.data()), static_cast<DWORD>(body.size()),
                    static_cast<DWORD>(body.size()), 0) &&
                WinHttpReceiveResponse(hrequest, nullptr)) {
                DWORD status = 0;
                DWORD sz = sizeof(status);
                if (WinHttpQueryHeaders(hrequest,
                        WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &status, &sz, WINHTTP_NO_HEADER_INDEX)) {
                    status_out = status;
                    ok = true;
                }
                DWORD avail = 0;
                while (WinHttpQueryDataAvailable(hrequest, &avail) && avail > 0) {
                    if (body_out.size() + avail > 16 * 1024) break;
                    std::string chunk(avail, '\0');
                    DWORD read = 0;
                    if (!WinHttpReadData(hrequest, chunk.data(), avail, &read) || read == 0) break;
                    body_out.append(chunk.data(), read);
                }
            }
            WinHttpCloseHandle(hrequest);
        }
        WinHttpCloseHandle(hconnect);
    }
    WinHttpCloseHandle(hsession);
    return ok;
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
    HINTERNET hsession = WinHttpOpen(L"ViruleSetup/1.0",
        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hsession) return false;
    WinHttpSetTimeouts(hsession, 10000, 10000, 15000, 30000);
    bool ok = false;
    bool overflow = false;
    HINTERNET hconnect = WinHttpConnect(hsession, host, port, 0);
    if (hconnect) {
        HINTERNET hrequest = WinHttpOpenRequest(hconnect, L"GET", path, nullptr,
            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
            secure ? WINHTTP_FLAG_SECURE : 0);
        if (hrequest) {
            if (WinHttpSendRequest(hrequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                    WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                WinHttpReceiveResponse(hrequest, nullptr)) {
                DWORD status = 0;
                DWORD sz = sizeof(status);
                if (WinHttpQueryHeaders(hrequest,
                        WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &status, &sz, WINHTTP_NO_HEADER_INDEX)) {
                    status_out = status;
                    ok = true;
                }
                if (max_bytes > 0) body_out.reserve(max_bytes < (1u << 20) ? max_bytes : (1u << 20));
                DWORD avail = 0;
                while (WinHttpQueryDataAvailable(hrequest, &avail) && avail > 0) {
                    if (body_out.size() + avail > max_bytes) { overflow = true; break; }
                    std::string chunk(avail, '\0');
                    DWORD read = 0;
                    if (!WinHttpReadData(hrequest, chunk.data(), avail, &read) || read == 0) break;
                    body_out.append(chunk.data(), read);
                }
            }
            WinHttpCloseHandle(hrequest);
        }
        WinHttpCloseHandle(hconnect);
    }
    WinHttpCloseHandle(hsession);
    if (overflow) {
        body_out.clear();
        return false;
    }
    return ok;
}

// Bounded JSON POST to an explicit host/port, the POST twin of http_get: the
// Admin manifest check uses it when it carries pending usage batches
// (shared/usage_checkin.hpp), and `port`/`secure` exist for the same
// development seam. Same failure contract as http_get, which is what the
// update-health record relies on: `status_out` is 0 exactly when NO HTTP
// response was received (DNS, connect, TLS, timeout), and non-zero for any
// answer the service gave, whatever its status. `timeouts` (WinHTTP resolve,
// connect, send, receive, in ms) defaults to the manifest check's posture;
// the evidence test transport (shared/evidence_queue.hpp) passes shorter ones.
struct Timeouts {
    int resolve_ms = 10000;
    int connect_ms = 10000;
    int send_ms = 15000;
    int receive_ms = 30000;
};

inline bool http_post_json(const wchar_t* host, unsigned short port, bool secure,
                           const wchar_t* path, const std::string& body,
                           size_t max_bytes, unsigned long& status_out,
                           std::string& body_out,
                           const Timeouts& timeouts = Timeouts{}) {
    status_out = 0;
    body_out.clear();
    HINTERNET hsession = WinHttpOpen(L"ViruleClient/1.0",
        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hsession) return false;
    WinHttpSetTimeouts(hsession, timeouts.resolve_ms, timeouts.connect_ms,
                       timeouts.send_ms, timeouts.receive_ms);
    bool ok = false;
    bool overflow = false;
    HINTERNET hconnect = WinHttpConnect(hsession, host, port, 0);
    if (hconnect) {
        HINTERNET hrequest = WinHttpOpenRequest(hconnect, L"POST", path, nullptr,
            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
            secure ? WINHTTP_FLAG_SECURE : 0);
        if (hrequest) {
            static const wchar_t* kHeaders = L"Content-Type: application/json\r\n";
            if (WinHttpSendRequest(hrequest, kHeaders, static_cast<DWORD>(-1L),
                    const_cast<char*>(body.data()), static_cast<DWORD>(body.size()),
                    static_cast<DWORD>(body.size()), 0) &&
                WinHttpReceiveResponse(hrequest, nullptr)) {
                DWORD status = 0;
                DWORD sz = sizeof(status);
                if (WinHttpQueryHeaders(hrequest,
                        WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &status, &sz, WINHTTP_NO_HEADER_INDEX)) {
                    status_out = status;
                    ok = true;
                }
                DWORD avail = 0;
                while (WinHttpQueryDataAvailable(hrequest, &avail) && avail > 0) {
                    if (body_out.size() + avail > max_bytes) { overflow = true; break; }
                    std::string chunk(avail, '\0');
                    DWORD read = 0;
                    if (!WinHttpReadData(hrequest, chunk.data(), avail, &read) || read == 0) break;
                    body_out.append(chunk.data(), read);
                }
            }
            WinHttpCloseHandle(hrequest);
        }
        WinHttpCloseHandle(hconnect);
    }
    WinHttpCloseHandle(hsession);
    if (overflow) {
        body_out.clear();
        return false;
    }
    return ok;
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
    return http_get(host, INTERNET_DEFAULT_HTTPS_PORT, true, path, max_bytes,
                    status_out, body_out);
}

// Streamed GET to a file with incremental SHA-256, for payloads far too
// large to buffer (the Admin package). Same posture as http_get: the hard
// cap comes from a trusted expectation (the manifest's declared size), and
// running past it FAILS rather than truncates. The target file is written
// fresh and removed on any failure. `on_progress` (may be empty) is invoked
// per chunk so a long download can keep the process's activity clock alive;
// returning false ABORTS the download (an explicit uninstall cancelling an
// in-flight update must never wait out a 300MB transfer), which counts as
// failure and removes the partial file.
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
            HINTERNET hsession = WinHttpOpen(L"ViruleClient/1.0",
                WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME,
                WINHTTP_NO_PROXY_BYPASS, 0);
            if (hsession) {
                // A large download over a slow link needs a patient receive
                // timeout per read, not per transfer.
                WinHttpSetTimeouts(hsession, 10000, 10000, 30000, 60000);
                HINTERNET hconnect = WinHttpConnect(hsession, host,
                    INTERNET_DEFAULT_HTTPS_PORT, 0);
                if (hconnect) {
                    HINTERNET hrequest = WinHttpOpenRequest(hconnect, L"GET", path,
                        nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                        WINHTTP_FLAG_SECURE);
                    if (hrequest) {
                        if (WinHttpSendRequest(hrequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                            WinHttpReceiveResponse(hrequest, nullptr)) {
                            DWORD status = 0;
                            DWORD sz = sizeof(status);
                            if (WinHttpQueryHeaders(hrequest,
                                    WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                    WINHTTP_HEADER_NAME_BY_INDEX, &status, &sz,
                                    WINHTTP_NO_HEADER_INDEX)) {
                                status_out = status;
                                ok = (status == 200);
                            }
                            if (ok) {
                                std::string chunk;
                                DWORD avail = 0;
                                while (WinHttpQueryDataAvailable(hrequest, &avail) && avail > 0) {
                                    if (size_out + avail > max_bytes) { failed = true; break; }
                                    chunk.resize(avail);
                                    DWORD read = 0;
                                    if (!WinHttpReadData(hrequest, chunk.data(), avail, &read) ||
                                        read == 0) {
                                        break;
                                    }
                                    if (!out.write(chunk.data(), (std::streamsize)read).good()) {
                                        failed = true;
                                        break;
                                    }
                                    if (BCryptHashData(hash, (PUCHAR)chunk.data(), read, 0) != 0) {
                                        failed = true;
                                        break;
                                    }
                                    size_out += read;
                                    if (on_progress && !on_progress()) {
                                        failed = true; // cancelled
                                        break;
                                    }
                                }
                            }
                        }
                        WinHttpCloseHandle(hrequest);
                    }
                    WinHttpCloseHandle(hconnect);
                }
                WinHttpCloseHandle(hsession);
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
// the file and resumes from its length. Nothing here logs.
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
    HINTERNET hsession = WinHttpOpen(L"ViruleClient/1.0",
        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hsession) return false;
    WinHttpSetTimeouts(hsession, 10000, 10000, 30000, 60000);
    bool ok = false;
    bool failed = false;
    HINTERNET hconnect = WinHttpConnect(hsession, host, port, 0);
    if (hconnect) {
        HINTERNET hrequest = WinHttpOpenRequest(hconnect, L"GET", path.c_str(), nullptr,
            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, secure ? WINHTTP_FLAG_SECURE : 0);
        if (hrequest) {
            DWORD redirect = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
            WinHttpSetOption(hrequest, WINHTTP_OPTION_REDIRECT_POLICY, &redirect, sizeof(redirect));
            if (WinHttpSendRequest(hrequest,
                    headers.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : headers.c_str(),
                    headers.empty() ? 0 : static_cast<DWORD>(-1L),
                    WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                WinHttpReceiveResponse(hrequest, nullptr)) {
                DWORD status = 0;
                DWORD sz = sizeof(status);
                if (WinHttpQueryHeaders(hrequest,
                        WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &status, &sz, WINHTTP_NO_HEADER_INDEX)) {
                    status_out = status;
                    ok = (status == 206);
                    if (!ok && status == 200 && whole_length > 0) {
                        // Content-Length as a 64-bit number; absent (chunked) = refused.
                        unsigned long long length = 0;
                        DWORD lsz = sizeof(length);
                        if (WinHttpQueryHeaders(hrequest,
                                WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER64,
                                WINHTTP_HEADER_NAME_BY_INDEX, &length, &lsz, WINHTTP_NO_HEADER_INDEX)) {
                            ok = (length == whole_length);
                        }
                    }
                }
                if (ok) {
                    std::string chunk;
                    DWORD avail = 0;
                    while (WinHttpQueryDataAvailable(hrequest, &avail) && avail > 0) {
                        if (bytes_out + avail > max_bytes) { failed = true; break; }
                        chunk.resize(avail);
                        DWORD read = 0;
                        if (!WinHttpReadData(hrequest, chunk.data(), avail, &read) || read == 0) break;
                        if (fwrite(chunk.data(), 1, read, out) != read) { failed = true; break; }
                        bytes_out += read;
                        if (keep_going && !keep_going()) { failed = true; break; }
                    }
                }
            }
            WinHttpCloseHandle(hrequest);
        }
        WinHttpCloseHandle(hconnect);
    }
    WinHttpCloseHandle(hsession);
    return ok && !failed;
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
    HINTERNET hsession = WinHttpOpen(L"ViruleClient/1.0",
        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hsession) return false;
    WinHttpSetTimeouts(hsession, timeouts.resolve_ms, timeouts.connect_ms,
                       timeouts.send_ms, timeouts.receive_ms);
    bool ok = false;
    bool overflow = false;
    HINTERNET hconnect = WinHttpConnect(hsession, host, port, 0);
    if (hconnect) {
        HINTERNET hrequest = WinHttpOpenRequest(hconnect, method, path.c_str(), nullptr,
            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
            secure ? WINHTTP_FLAG_SECURE : 0);
        if (hrequest) {
            DWORD redirect = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
            WinHttpSetOption(hrequest, WINHTTP_OPTION_REDIRECT_POLICY, &redirect, sizeof(redirect));
            if (WinHttpSendRequest(hrequest,
                    headers.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : headers.c_str(),
                    headers.empty() ? 0 : static_cast<DWORD>(-1L),
                    body.empty() ? WINHTTP_NO_REQUEST_DATA : const_cast<char*>(body.data()),
                    static_cast<DWORD>(body.size()), static_cast<DWORD>(body.size()), 0) &&
                WinHttpReceiveResponse(hrequest, nullptr)) {
                DWORD status = 0;
                DWORD sz = sizeof(status);
                if (WinHttpQueryHeaders(hrequest,
                        WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &status, &sz, WINHTTP_NO_HEADER_INDEX)) {
                    status_out = status;
                    ok = true;
                }
                DWORD avail = 0;
                while (WinHttpQueryDataAvailable(hrequest, &avail) && avail > 0) {
                    if (body_out.size() + avail > max_bytes) { overflow = true; break; }
                    std::string chunk(avail, '\0');
                    DWORD read = 0;
                    if (!WinHttpReadData(hrequest, chunk.data(), avail, &read) || read == 0) break;
                    body_out.append(chunk.data(), read);
                }
            }
            WinHttpCloseHandle(hrequest);
        }
        WinHttpCloseHandle(hconnect);
    }
    WinHttpCloseHandle(hsession);
    if (overflow) {
        body_out.clear();
        return false;
    }
    return ok;
}

} // namespace vclient::http
