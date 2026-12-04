// Hybrid post-quantum HTTPS: libcurl + OpenSSL 3.5 with the Windows trust
// decision inside the handshake. Contract and guarantees:
// include/virule/core/net/hybrid_https.hpp. Design authority:
// docs/specs/post-quantum-cryptography.md section 8. Evidence (live hosts,
// badssl failure cases, WinHTTP comparison, proxy and escaping equivalence):
// tests/hybrid_tls.
//
// Vendored byte-identical into virule-client/third_party/virule_core/net/.

#include "virule/core/net/hybrid_https.hpp"

#if !defined(_WIN32)
#error "hybrid_https is the Windows transport"
#endif

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <wincrypt.h>
#include <winhttp.h>

// OpenSSL after wincrypt.h: openssl/types.h undefines wincrypt's X509_NAME,
// X509_EXTENSIONS, PKCS7_SIGNER_INFO and OCSP_* macros on its first include.
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <curl/curl.h>
#include <winsock2.h>
#include <mswsock.h>   // SO_CONNECT_TIME (the constant only)

#include "virule/core/pqc/openssl_crypto.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "winhttp.lib")

namespace virule::core::net {
namespace detail {

// One ClientHello: X25519MLKEM768 first, then X25519, secp256r1, secp384r1;
// '*' marks the groups that carry a key share (OpenSSL 3.5 group syntax).
// tests/hybrid_tls parses the ClientHello this produces.
constexpr const char* kGroups = "*X25519MLKEM768:*X25519:secp256r1:secp384r1";

// WinHTTP's WINHTTP_DEFAULT_MAX_HTTP_AUTOMATIC_REDIRECTS (measured: 10
// redirects followed, the 11th fails the request).
constexpr int kMaxRedirects = 10;

// ---------------------------------------------------------------- text --

inline std::string to_utf8(const std::wstring& w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                                      nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), n,
                        nullptr, nullptr);
    return out;
}

inline std::wstring from_utf8(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

inline wchar_t wlower(wchar_t c) { return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c + 32) : c; }
inline char clower(char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c; }

inline bool wieq(std::wstring_view a, std::wstring_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) if (wlower(a[i]) != wlower(b[i])) return false;
    return true;
}

inline bool cistarts(std::string_view s, std::string_view prefix) {
    if (s.size() < prefix.size()) return false;
    for (size_t i = 0; i < prefix.size(); ++i) if (clower(s[i]) != clower(prefix[i])) return false;
    return true;
}

inline std::string_view trim(std::string_view v) {
    while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.remove_prefix(1);
    while (!v.empty() && (v.back() == ' ' || v.back() == '\t' || v.back() == '\r' || v.back() == '\n')) v.remove_suffix(1);
    return v;
}

inline void wipe(std::string& s) {
    if (!s.empty()) SecureZeroMemory(s.data(), s.size());
    s.clear();
}

// ---------------------------------------------------- object-name escape --

// WinHttpOpenRequest's default escaping of the object name, as measured for
// every code point 1..0x7F plus non-ASCII (tests/hybrid_tls): the control
// characters, space, DEL and " # < > [ \ ] ^ ` { | } become %XX (uppercase
// hex) in the path and in the query; '%' is never escaped (an existing
// escape stays one); non-ASCII is percent-encoded UTF-8 in the path and sent
// as raw UTF-8 in the query. The first '?' starts the query.
inline std::string escape_object_name(const std::string& utf8) {
    static const char* kHex = "0123456789ABCDEF";
    std::string out;
    out.reserve(utf8.size() + 8);
    bool in_query = false;
    for (const char ch : utf8) {
        const unsigned char c = static_cast<unsigned char>(ch);
        if (c == '?' && !in_query) {
            in_query = true;
            out.push_back('?');
            continue;
        }
        bool escape = c <= 0x20 || c == 0x7F || c == '"' || c == '#' || c == '<' || c == '>' ||
                      c == '[' || c == '\\' || c == ']' || c == '^' || c == '`' || c == '{' ||
                      c == '|' || c == '}';
        if (c >= 0x80) escape = !in_query;
        if (escape) {
            out.push_back('%');
            out.push_back(kHex[c >> 4]);
            out.push_back(kHex[c & 0xF]);
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    if (out.empty() || out[0] != '/') out.insert(out.begin(), '/');
    return out;
}

// ---------------------------------------------------------------- proxy --

// The WinHTTP default proxy configuration (netsh winhttp; the registry
// setting WINHTTP_ACCESS_TYPE_DEFAULT_PROXY reads). Read on every request,
// as every WinHttpOpen did.
struct ProxyConfig {
    bool named = false;     // WINHTTP_ACCESS_TYPE_NAMED_PROXY
    std::wstring list;      // lpszProxy
    std::wstring bypass;    // lpszProxyBypass
};

inline ProxyConfig machine_proxy_config() {
    ProxyConfig cfg;
    WINHTTP_PROXY_INFO info{};
    if (WinHttpGetDefaultProxyConfiguration(&info)) {
        cfg.named = info.dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY;
        if (info.lpszProxy) cfg.list = info.lpszProxy;
        if (info.lpszProxyBypass) cfg.bypass = info.lpszProxyBypass;
        if (info.lpszProxy) GlobalFree(info.lpszProxy);
        if (info.lpszProxyBypass) GlobalFree(info.lpszProxyBypass);
    }
    if (cfg.list.empty()) cfg.named = false;
    return cfg;
}

// WinHTTP's list separators, measured: ';' and white space.
inline std::vector<std::wstring> split_list(const std::wstring& s) {
    std::vector<std::wstring> out;
    std::wstring cur;
    for (const wchar_t c : s) {
        if (c == L';' || c == L' ' || c == L'\t' || c == L'\r' || c == L'\n') {
            if (!cur.empty()) out.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    if (!cur.empty()) out.push_back(cur);
    return out;
}

// '*' is the only wildcard (measured: '?' is literal); case-insensitive.
inline bool wildcard_match(std::wstring_view pat, std::wstring_view s) {
    size_t p = 0, i = 0, star = std::wstring_view::npos, mark = 0;
    while (i < s.size()) {
        if (p < pat.size() && pat[p] == L'*') {
            star = p++;
            mark = i;
        } else if (p < pat.size() && wlower(pat[p]) == wlower(s[i])) {
            ++p;
            ++i;
        } else if (star != std::wstring_view::npos) {
            p = star + 1;
            i = ++mark;
        } else {
            return false;
        }
    }
    while (p < pat.size() && pat[p] == L'*') ++p;
    return p == pat.size();
}

inline bool is_loopback_host(const std::wstring& host) {
    if (wieq(host, L"localhost") || host == L"::1" || host == L"[::1]") return true;
    if (host.rfind(L"127.", 0) != 0) return false;
    for (const wchar_t c : host) if (!(c == L'.' || (c >= L'0' && c <= L'9'))) return false;
    return true;
}

// One bypass entry, measured: "<local>" = a host name without a period;
// an optional "scheme://" prefix must equal the request's scheme; an
// optional ":port" suffix must equal its port; the rest is a wildcard
// pattern over the host name ("example.test" does NOT match
// "api.example.test").
inline bool bypass_entry_matches(std::wstring e, bool secure, const std::wstring& host,
                                 unsigned short port) {
    if (wieq(e, L"<local>")) return host.find(L'.') == std::wstring::npos && host.find(L':') == std::wstring::npos;
    const size_t sep = e.find(L"://");
    if (sep != std::wstring::npos) {
        if (!wieq(std::wstring_view(e).substr(0, sep), secure ? L"https" : L"http")) return false;
        e = e.substr(sep + 3);
    }
    const size_t colon = e.rfind(L':');
    if (colon != std::wstring::npos && colon + 1 < e.size() && e.find(L':') == colon) {
        unsigned long want = 0;
        for (size_t i = colon + 1; i < e.size(); ++i) {
            if (e[i] < L'0' || e[i] > L'9') return false;
            want = want * 10 + static_cast<unsigned long>(e[i] - L'0');
            if (want > 65535) return false;
        }
        if (want != port) return false;
        e = e.substr(0, colon);
    }
    if (e.empty()) return false;
    return wildcard_match(e, host);
}

// The proxy for one request: "" = direct, otherwise "http://host:port".
// Measured WinHTTP rules: loopback hosts never use the proxy; a bypass match
// goes direct; a "scheme=" entry for the request's scheme wins, otherwise
// the first entry without "scheme="; only "scheme=" entries for other
// schemes (socks= included) mean direct; the first usable entry is used; an
// "http://" prefix on the proxy is accepted; a proxy without a port is :80.
inline std::string choose_proxy(const ProxyConfig& cfg, bool secure, const std::wstring& host,
                                unsigned short port) {
    if (!cfg.named || cfg.list.empty()) return {};
    if (is_loopback_host(host)) return {};
    for (const std::wstring& e : split_list(cfg.bypass)) {
        if (bypass_entry_matches(e, secure, host, port)) return {};
    }
    const wchar_t* want = secure ? L"https" : L"http";
    std::wstring specific, generic;
    for (const std::wstring& e : split_list(cfg.list)) {
        const size_t eq = e.find(L'=');
        if (eq != std::wstring::npos) {
            if (specific.empty() && wieq(std::wstring_view(e).substr(0, eq), want)) specific = e.substr(eq + 1);
        } else if (generic.empty()) {
            generic = e;
        }
    }
    std::wstring p = !specific.empty() ? specific : generic;
    if (p.empty()) return {};
    if (p.size() >= 7 && wieq(std::wstring_view(p).substr(0, 7), L"http://")) p = p.substr(7);
    if (p.find(L"://") != std::wstring::npos) return {};  // not an HTTP proxy WinHTTP's list form names
    while (!p.empty() && p.back() == L'/') p.pop_back();
    if (p.empty()) return {};
    const bool bracketed = p[0] == L'[';
    const size_t close = bracketed ? p.find(L']') : std::wstring::npos;
    const size_t colon = p.rfind(L':');
    const bool has_port = colon != std::wstring::npos && (!bracketed || (close != std::wstring::npos && colon > close));
    if (!has_port) p += L":80";
    return "http://" + to_utf8(p);
}

// ------------------------------------------------------------------ trust --

struct Trust {
    std::wstring server_name;      // the host this connection is made to (never the proxy)
    bool called = false;
    bool trusted = false;
    unsigned long policy_error = 0;   // CERT_CHAIN_POLICY_STATUS.dwError, or GetLastError of a failed call
};

// THE trust decision. Installed with SSL_CTX_set_cert_verify_callback, it
// REPLACES OpenSSL's X509_verify_cert entirely: the presented chain goes to
// the Windows chain engine and SSL policy, and OpenSSL's store is never
// read. Returning 0 aborts the handshake (SSL_VERIFY_PEER) before the client
// sends any application data.
inline int windows_chain_verify(X509_STORE_CTX* ctx, void* arg) noexcept {
    auto* trust = static_cast<Trust*>(arg);
    bool trusted = false;
    unsigned long policy_error = static_cast<unsigned long>(CERT_E_UNTRUSTEDROOT);
    HCERTSTORE mem = nullptr;
    PCCERT_CONTEXT leaf_ctx = nullptr;
    PCCERT_CHAIN_CONTEXT chain = nullptr;
    try {
        X509* leaf = X509_STORE_CTX_get0_cert(ctx);
        STACK_OF(X509)* presented = X509_STORE_CTX_get0_untrusted(ctx);
        if (trust && leaf && !trust->server_name.empty()) {
            mem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, nullptr);
            auto add = [&](X509* x, PCCERT_CONTEXT* out) -> bool {
                const int len = i2d_X509(x, nullptr);
                if (len <= 0) return false;
                std::vector<unsigned char> der(static_cast<size_t>(len));
                unsigned char* p = der.data();
                if (i2d_X509(x, &p) != len) return false;
                return CertAddEncodedCertificateToStore(mem, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                                        der.data(), static_cast<DWORD>(len),
                                                        CERT_STORE_ADD_USE_EXISTING, out) != FALSE;
            };
            bool built = mem != nullptr && add(leaf, &leaf_ctx) && leaf_ctx != nullptr;
            if (built && presented) {
                const int n = sk_X509_num(presented);
                for (int i = 0; i < n; ++i) {
                    X509* x = sk_X509_value(presented, i);
                    if (x && x != leaf) (void)add(x, nullptr);
                }
            }
            if (built) {
                // The server-auth usages the Windows SSL client validation
                // requests (server authentication, or the two legacy SGC OIDs).
                LPSTR usages[] = {const_cast<LPSTR>(szOID_PKIX_KP_SERVER_AUTH),
                                  const_cast<LPSTR>(szOID_SERVER_GATED_CRYPTO),
                                  const_cast<LPSTR>(szOID_SGC_NETSCAPE)};
                CERT_CHAIN_PARA para{};
                para.cbSize = sizeof(para);
                para.RequestedUsage.dwType = USAGE_MATCH_TYPE_OR;
                para.RequestedUsage.Usage.cUsageIdentifier = 3;
                para.RequestedUsage.Usage.rgpszUsageIdentifier = usages;
                // No revocation flags: no migrated path set
                // WINHTTP_ENABLE_SSL_REVOCATION. The default engine applies
                // automatic root update, enterprise and user roots, the
                // disallowed store and AIA retrieval of missing
                // intermediates, as for WinHTTP.
                if (CertGetCertificateChain(nullptr, leaf_ctx, nullptr, mem, &para, 0, nullptr, &chain)) {
                    std::wstring name = trust->server_name;
                    SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl{};
                    ssl.cbSize = sizeof(ssl);
                    ssl.dwAuthType = AUTHTYPE_SERVER;
                    ssl.fdwChecks = 0;
                    ssl.pwszServerName = name.data();
                    CERT_CHAIN_POLICY_PARA policy{};
                    policy.cbSize = sizeof(policy);
                    policy.pvExtraPolicyPara = &ssl;
                    CERT_CHAIN_POLICY_STATUS status{};
                    status.cbSize = sizeof(status);
                    if (CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain, &policy, &status)) {
                        policy_error = status.dwError;
                        trusted = status.dwError == 0;
                    } else {
                        policy_error = GetLastError();
                    }
                } else {
                    policy_error = GetLastError();
                }
            }
        }
    } catch (...) {
        trusted = false;
    }
    if (chain) CertFreeCertificateChain(chain);
    if (leaf_ctx) CertFreeCertificateContext(leaf_ctx);
    if (mem) CertCloseStore(mem, 0);
    if (trust) {
        trust->called = true;
        trust->trusted = trusted;
        trust->policy_error = trusted ? 0 : (policy_error ? policy_error : static_cast<unsigned long>(CERT_E_UNTRUSTEDROOT));
    }
    if (!trusted) X509_STORE_CTX_set_error(ctx, X509_V_ERR_CERT_REJECTED);
    return trusted ? 1 : 0;
}

// The TLS policy on one SSL_CTX: the group list, TLS 1.2 minimum, peer
// verification required, the Windows trust decision in place of OpenSSL's,
// and NO key-log callback (libcurl installs one on every context when its
// SSLKEYLOGFILE support is active; with it removed no TLS secret can leave
// the process even if a key-log file were open). Runs after libcurl's own
// context setup (CURLOPT_SSL_CTX_FUNCTION). Any failure fails the
// connection (closed).
inline bool apply_tls_policy(SSL_CTX* ctx, Trust* trust) {
    if (!ctx || !trust) return false;
    if (SSL_CTX_set1_groups_list(ctx, kGroups) != 1) return false;
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) return false;
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
    SSL_CTX_set_cert_verify_callback(ctx, windows_chain_verify, trust);
    SSL_CTX_set_keylog_callback(ctx, nullptr);
    return true;
}

inline CURLcode ssl_ctx_callback(CURL*, void* ssl_ctx, void* userptr) {
    return apply_tls_policy(static_cast<SSL_CTX*>(ssl_ctx), static_cast<Trust*>(userptr))
        ? CURLE_OK : CURLE_SSL_CONNECT_ERROR;
}

// ------------------------------------------------------------------- init --

// SSLKEYLOGFILE IS NEVER HONOURED. libcurl's OpenSSL backend reads that
// variable ONCE, inside curl_global_init (Win32 GetEnvironmentVariableA),
// opens the named file for appending and writes every TLS secret of every
// connection into it. In a VIRULE process that would be an unguarded
// environment seam (.claude/rules/security-and-integrity.md item 3), so the
// variable is hidden from libcurl for exactly that call: removed from the
// Win32 environment and from the C runtime's (static CRT: this module's
// copy), then both restored to exactly their previous values, so the
// process and every child it starts keep their environment. OpenSSL's own
// SSLKEYLOGFILE support is compiled out (OPENSSL_NO_SSLKEYLOG), and
// apply_tls_policy removes the key-log callback from every context as a
// second, independent barrier. tests/hybrid_tls proves no file is created.
class KeylogVariableHidden {
public:
    KeylogVariableHidden() {
        win32_set_ = read_win32(win32_);
        wchar_t* crt = nullptr;
        size_t n = 0;
        if (_wdupenv_s(&crt, &n, kName) == 0 && crt) {
            crt_set_ = true;
            crt_ = crt;
        }
        free(crt);
        if (crt_set_) (void)_wputenv_s(kName, L"");   // removes it (also from Win32)
        SetEnvironmentVariableW(kName, nullptr);
    }
    ~KeylogVariableHidden() {
        if (crt_set_) (void)_wputenv_s(kName, crt_.c_str());   // also writes Win32
        SetEnvironmentVariableW(kName, win32_set_ ? win32_.c_str() : nullptr);
    }
    KeylogVariableHidden(const KeylogVariableHidden&) = delete;
    KeylogVariableHidden& operator=(const KeylogVariableHidden&) = delete;

private:
    static constexpr const wchar_t* kName = L"SSLKEYLOGFILE";
    static bool read_win32(std::wstring& out) {
        SetLastError(ERROR_SUCCESS);
        DWORD need = GetEnvironmentVariableW(kName, nullptr, 0);
        if (need == 0) return GetLastError() != ERROR_ENVVAR_NOT_FOUND;   // present and empty
        for (;;) {
            out.assign(need, L'\0');
            const DWORD got = GetEnvironmentVariableW(kName, out.data(), need);
            if (got < need) {
                out.resize(got);
                return true;
            }
            need = got;   // grew in between: ask again
        }
    }
    bool win32_set_ = false;
    std::wstring win32_;
    bool crt_set_ = false;
    std::wstring crt_;
};

inline bool ensure_initialized() {
    static std::once_flag once;
    static bool ok = false;
    std::call_once(once, [] {
        // OpenSSL first, with config loading off: the config "once" gate is
        // shared, so libcurl's own OPENSSL_INIT_LOAD_CONFIG request inside
        // curl_global_init can no longer load anything.
        virule::core::pqc::ensure_openssl();
        const bool ssl_ok = OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, nullptr) == 1;
        if (!ssl_ok) return;
        const KeylogVariableHidden hidden;   // restored when this scope ends
        ok = curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK;
    });
    return ok;
}

// ------------------------------------------------------------------ a hop --

struct Hop {
    const BodySink* sink = nullptr;
    const HeaderCheck* check = nullptr;
    Response* response = nullptr;
    CURL* curl = nullptr;
    bool secure = true;
    Redirects policy = Redirects::WinHttpDefault;
    // the response being parsed
    bool in_block = false;
    long code = 0;
    std::string location, content_type;
    long long content_length = -1;
    // outcome
    bool final_seen = false;     // a non-1xx header block completed
    bool follow = false;         // ...and it is a redirect this policy follows
    bool stopped = false;
    std::string tls_version, tls_group;
};

inline bool is_followed_code(long c) { return c == 301 || c == 302 || c == 303 || c == 307 || c == 308; }

inline void capture_tls(Hop& h) {
    curl_tlssessioninfo* info = nullptr;
    if (curl_easy_getinfo(h.curl, CURLINFO_TLS_SSL_PTR, &info) == CURLE_OK && info &&
        info->backend == CURLSSLBACKEND_OPENSSL && info->internals) {
        SSL* ssl = static_cast<SSL*>(info->internals);
        const char* v = SSL_get_version(ssl);
        const char* g = SSL_get0_group_name(ssl);
        h.tls_version = v ? v : "";
        h.tls_group = g ? g : "";
    }
}

inline size_t header_callback(char* buf, size_t size, size_t n, void* ud) {
    Hop& h = *static_cast<Hop*>(ud);
    const size_t len = size * n;
    const std::string_view raw(buf, len);
    const std::string_view line = trim(raw);
    if (cistarts(raw, "HTTP/")) {
        h.in_block = true;
        h.code = 0;
        h.location.clear();
        h.content_type.clear();
        h.content_length = -1;
        const size_t sp = raw.find(' ');
        if (sp != std::string_view::npos) {
            long c = 0;
            size_t i = sp + 1;
            while (i < raw.size() && raw[i] == ' ') ++i;
            for (int k = 0; k < 3 && i < raw.size() && raw[i] >= '0' && raw[i] <= '9'; ++k, ++i) c = c * 10 + (raw[i] - '0');
            h.code = c;
        }
        if (h.secure) capture_tls(h);
        return len;
    }
    if (!h.in_block) return len;   // trailers
    if (line.empty()) {
        h.in_block = false;
        if (h.code >= 100 && h.code < 200) return len;   // informational
        h.final_seen = true;
        const bool downgrade = h.secure && cistarts(trim(h.location), "http:");
        h.follow = h.policy == Redirects::WinHttpDefault && is_followed_code(h.code) &&
                   !trim(h.location).empty() && !downgrade;
        if (!h.follow) {
            Response& r = *h.response;
            r.received = true;
            r.status = static_cast<unsigned long>(h.code);
            r.content_length = h.content_length;
            r.content_type = h.content_type;
            r.location = h.location;
            if (h.check && *h.check && !(*h.check)(r)) {
                h.stopped = true;
                return 0;   // stop before the body
            }
        }
        return len;
    }
    const size_t colon = line.find(':');
    if (colon == std::string_view::npos) return len;
    const std::string_view name = trim(line.substr(0, colon));
    const std::string_view value = trim(line.substr(colon + 1));
    auto is = [&](std::string_view want) { return name.size() == want.size() && cistarts(name, want); };
    if (is("location")) {
        h.location.assign(value);
    } else if (is("content-type")) {
        h.content_type.assign(value);
    } else if (is("content-length")) {
        long long v = 0;
        bool okv = !value.empty();
        for (const char c : value) {
            if (c < '0' || c > '9' || v > (0x7FFFFFFFFFFFFFFFLL - 9) / 10) { okv = false; break; }
            v = v * 10 + (c - '0');
        }
        h.content_length = okv ? v : -1;
    }
    return len;
}

inline size_t write_callback(char* data, size_t size, size_t n, void* ud) {
    Hop& h = *static_cast<Hop*>(ud);
    const size_t len = size * n;
    if (h.follow) return len;                     // a redirect's own body is not the answer
    if (!h.sink || !*h.sink) return len;
    if (!(*h.sink)(data, len)) {
        h.stopped = true;
        return 0;
    }
    return len;
}

struct Target {
    bool secure = true;
    std::wstring host;
    unsigned short port = 443;
    std::string object;   // escaped path and query
};

inline std::string url_for(const Target& t) {
    std::string host = to_utf8(t.host);
    if (host.find(':') != std::string::npos && (host.empty() || host[0] != '[')) host = "[" + host + "]";
    std::string url = (t.secure ? "https://" : "http://") + host;
    if (t.port != (t.secure ? 443 : 80)) url += ":" + std::to_string(t.port);
    return url + t.object;
}

inline bool parse_redirect(const char* absolute, Target& out) {
    CURLU* u = curl_url();
    if (!u) return false;
    bool ok = false;
    if (curl_url_set(u, CURLUPART_URL, absolute, 0) == CURLUE_OK) {
        char *scheme = nullptr, *host = nullptr, *port = nullptr, *path = nullptr, *query = nullptr;
        curl_url_get(u, CURLUPART_SCHEME, &scheme, 0);
        curl_url_get(u, CURLUPART_HOST, &host, 0);
        curl_url_get(u, CURLUPART_PORT, &port, CURLU_DEFAULT_PORT);
        curl_url_get(u, CURLUPART_PATH, &path, 0);
        curl_url_get(u, CURLUPART_QUERY, &query, 0);
        if (scheme && host && port) {
            const bool https = cistarts(scheme, "https") && std::strlen(scheme) == 5;
            const bool http = cistarts(scheme, "http") && std::strlen(scheme) == 4;
            const long p = std::strtol(port, nullptr, 10);
            if ((https || http) && p > 0 && p <= 65535) {
                std::string h = host;
                if (h.size() > 2 && h.front() == '[' && h.back() == ']') h = h.substr(1, h.size() - 2);
                out.secure = https;
                out.host = from_utf8(h);
                out.port = static_cast<unsigned short>(p);
                std::string object = path ? path : "/";
                if (query) object += std::string("?") + query;
                out.object = escape_object_name(object);
                ok = !out.host.empty();
            }
        }
        curl_free(scheme); curl_free(host); curl_free(port); curl_free(path); curl_free(query);
    }
    curl_url_cleanup(u);
    return ok;
}

// The caller's header lines, UTF-8, without empties.
inline std::vector<std::string> header_lines(const std::wstring& headers) {
    std::vector<std::string> out;
    std::string all = to_utf8(headers);
    size_t start = 0;
    while (start < all.size()) {
        size_t end = all.find('\n', start);
        if (end == std::string::npos) end = all.size();
        std::string line = all.substr(start, end - start);
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
        if (!trim(line).empty()) out.push_back(std::move(line));
        else wipe(line);
        start = end + 1;
    }
    wipe(all);
    return out;
}

inline bool has_header(const std::vector<std::string>& lines, std::string_view name) {
    for (const std::string& l : lines) {
        const size_t c = l.find(':');
        if (c != std::string::npos && trim(std::string_view(l).substr(0, c)).size() == name.size() &&
            cistarts(trim(std::string_view(l).substr(0, c)), name)) return true;
    }
    return false;
}

inline void drop_header(std::vector<std::string>& lines, std::string_view name) {
    for (auto it = lines.begin(); it != lines.end();) {
        const size_t c = it->find(':');
        const std::string_view n = c == std::string::npos ? std::string_view() : trim(std::string_view(*it).substr(0, c));
        if (n.size() == name.size() && cistarts(n, name)) {
            wipe(*it);
            it = lines.erase(it);
        } else {
            ++it;
        }
    }
}

inline std::string hex32(unsigned long v) {
    char b[16];
    std::snprintf(b, sizeof(b), "0x%08lX", v);
    return b;
}

thread_local Handshake t_last;

// WinHTTP's two bounds on REACHING the server, kept exactly (measured,
// tests/hybrid_tls [timeouts]): name resolution within resolve_ms (0 = no
// bound, as WinHTTP) and then the TCP connection (to the server or the
// proxy) within connect_ms. libcurl's own connect timeout covers DNS, TCP
// and the TLS handshake together (and its connect timer is only stamped
// once TLS is up), so the hop is driven through the multi interface and the
// phases are read from the connection sockets themselves between polls
// (every 25 ms at most): no socket yet = resolving; sockets without an
// established TCP connection (SO_CONNECT_TIME) = connecting; one
// established = reached. A dead
// address then fails when WinHTTP's did, while a live but slow TLS
// handshake keeps the generous CURLOPT_CONNECTTIMEOUT_MS bound.
struct ReachLimit {
    long resolve_ms = 0;
    long connect_ms = 0;
};

struct SocketWatch {
    std::vector<curl_socket_t> open;   // libcurl's connection sockets, while open
    ULONGLONG first_at = 0;            // when the first one was created
};

inline int watch_sockopt(void* clientp, curl_socket_t s, curlsocktype purpose) {
    auto* w = static_cast<SocketWatch*>(clientp);
    if (w && purpose == CURLSOCKTYPE_IPCXN) {
        w->open.push_back(s);
        if (w->first_at == 0) w->first_at = GetTickCount64();
    }
    return CURL_SOCKOPT_OK;
}

inline int watch_close(void* clientp, curl_socket_t s) {
    auto* w = static_cast<SocketWatch*>(clientp);
    if (w) w->open.erase(std::remove(w->open.begin(), w->open.end(), s), w->open.end());
    return closesocket(s);
}

// SO_CONNECT_TIME: 0xFFFFFFFF until the TCP connection is established
// (getpeername() already names the peer of a connect in progress on Windows,
// so it cannot tell).
inline bool any_connected(const SocketWatch& w) {
    for (const curl_socket_t s : w.open) {
        DWORD seconds = 0xFFFFFFFF;
        int len = static_cast<int>(sizeof(seconds));
        if (getsockopt(s, SOL_SOCKET, SO_CONNECT_TIME, reinterpret_cast<char*>(&seconds), &len) == 0 &&
            seconds != 0xFFFFFFFF) {
            return true;
        }
    }
    return false;
}

inline CURLcode run_hop(CURL* curl, const ReachLimit& limit, const SocketWatch& watch, bool& reach_timeout,
                        char* errbuf) {
    reach_timeout = false;
    bool reached = false;
    CURLM* multi = curl_multi_init();
    if (!multi) return CURLE_OUT_OF_MEMORY;
    if (curl_multi_add_handle(multi, curl) != CURLM_OK) {
        curl_multi_cleanup(multi);
        return CURLE_OUT_OF_MEMORY;
    }
    const ULONGLONG start = GetTickCount64();
    CURLcode result = CURLE_OK;
    bool done = false;
    while (!done) {
        int running = 0;
        if (curl_multi_perform(multi, &running) != CURLM_OK) {
            result = CURLE_RECV_ERROR;
            break;
        }
        int queued = 0;
        while (CURLMsg* msg = curl_multi_info_read(multi, &queued)) {
            if (msg->msg == CURLMSG_DONE && msg->easy_handle == curl) {
                result = msg->data.result;
                done = true;
            }
        }
        if (done) break;
        if (running == 0) {
            result = CURLE_RECV_ERROR;   // not reached in practice: DONE is always queued
            break;
        }
        if (!reached) reached = any_connected(watch);
        if (!reached) {
            const ULONGLONG now = GetTickCount64();
            const bool dns_late = watch.first_at == 0 && limit.resolve_ms > 0 &&
                                  now - start > static_cast<ULONGLONG>(limit.resolve_ms);
            const bool tcp_late = watch.first_at != 0 && limit.connect_ms > 0 &&
                                  now - watch.first_at > static_cast<ULONGLONG>(limit.connect_ms);
            if (dns_late || tcp_late) {
                reach_timeout = true;
                result = CURLE_OPERATION_TIMEDOUT;
                std::snprintf(errbuf, CURL_ERROR_SIZE, "%s not completed within the %ld ms WinHTTP bound",
                              dns_late ? "name resolution" : "connection",
                              dns_late ? limit.resolve_ms : limit.connect_ms);
                break;
            }
        }
        curl_multi_poll(multi, nullptr, 0, 25, nullptr);
    }
    curl_multi_remove_handle(multi, curl);
    curl_multi_cleanup(multi);
    return result;
}

// One request with an explicit proxy configuration: perform() passes the
// machine's; the equivalence tests pass loopback ones. Nothing else differs.
inline bool perform_with(const Request& rq, Response& rs, const BodySink& sink,
                         const HeaderCheck& check, const ProxyConfig& proxy) {
    rs = Response{};
    t_last = Handshake{};
    if (!ensure_initialized()) {
        rs.error = "transport initialization failed";
        return false;
    }

    Target target;
    target.secure = rq.secure;
    target.host = rq.host;
    target.port = rq.port;
    target.object = escape_object_name(to_utf8(rq.path.empty() ? std::wstring(L"/") : rq.path));
    std::string method = to_utf8(rq.method.empty() ? std::wstring(L"GET") : rq.method);
    for (char& c : method) if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 32);
    const std::string* body = (rq.body && !rq.body->empty()) ? rq.body : nullptr;
    std::vector<std::string> lines = header_lines(rq.headers);
    const std::string agent = to_utf8(rq.user_agent);

    // Timeouts (header comment on Timeouts; measured in tests/hybrid_tls):
    // reaching the server keeps WinHTTP's resolve and connect bounds
    // (run_hop); DNS + TCP + TLS together get resolve + connect + receive;
    // after that, a transfer that moves no byte fails after the receive (or
    // send) timeout plus 3 s, because WinHTTP was measured to give up on a
    // silent server 0 to 3 s after its receive timeout (5 s -> 5.0 to 8.0 s,
    // 10 s -> 12 s, 20 s -> 21 to 23 s): the transport waits as long as
    // WinHTTP ever did, so it never gives up on a live but slow server sooner.
    const Timeouts& t = rq.timeouts;
    const long connect_ms = static_cast<long>(std::max(0, t.resolve_ms)) + std::max(0, t.connect_ms) +
                            std::max(0, t.receive_ms);
    const long idle_ms = static_cast<long>(std::max(std::max(0, t.send_ms), std::max(0, t.receive_ms)));
    const long idle_s = idle_ms > 0 ? (idle_ms + 999) / 1000 + 3 : 0;
    ReachLimit reach;
    reach.resolve_ms = std::max(0, t.resolve_ms);
    reach.connect_ms = std::max(0, t.connect_ms);

    bool result = false;
    for (int hop = 0;; ++hop) {
        if (target.host.empty()) {
            rs.error = "no host";
            break;
        }
        CURL* curl = curl_easy_init();
        if (!curl) {
            rs.error = "transport handle unavailable";
            break;
        }
        Trust trust;
        SocketWatch watch;   // outlives curl_easy_cleanup below (the close callback may run there)
        trust.server_name = target.host;
        Hop h;
        h.sink = &sink;
        h.check = &check;
        h.response = &rs;
        h.curl = curl;
        h.secure = target.secure;
        h.policy = rq.redirects;

        const std::string url = url_for(target);
        const std::string proxy_url = choose_proxy(proxy, target.secure, target.host, target.port);

        // Headers: the caller's, plus removals of what libcurl would add and
        // WinHTTP never sent.
        curl_slist* slist = nullptr;
        bool slist_ok = true;
        auto append = [&](const std::string& l) {
            curl_slist* next = curl_slist_append(slist, l.c_str());
            if (!next) { slist_ok = false; return; }
            slist = next;
        };
        for (const std::string& l : lines) append(l);
        if (!has_header(lines, "accept")) append("Accept:");
        if (!has_header(lines, "content-type")) append("Content-Type:");
        append("Expect:");

        curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
        curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, target.secure ? "https" : "http");
        curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
        curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
        curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, static_cast<long>(CURL_HTTP_VERSION_1_1));
        curl_easy_setopt(curl, CURLOPT_PATH_AS_IS, 1L);
        curl_easy_setopt(curl, CURLOPT_USERAGENT, agent.empty() ? nullptr : agent.c_str());
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, slist);
        curl_easy_setopt(curl, CURLOPT_HEADEROPT, static_cast<long>(CURLHEADER_SEPARATE));
        // Proxy: exactly the WinHTTP decision; "" disables every proxy,
        // environment variables included, and NOPROXY "" stops libcurl from
        // reading NO_PROXY.
        curl_easy_setopt(curl, CURLOPT_PROXY, proxy_url.c_str());
        curl_easy_setopt(curl, CURLOPT_NOPROXY, "");
        curl_easy_setopt(curl, CURLOPT_PROXYTYPE, static_cast<long>(CURLPROXY_HTTP));
        curl_easy_setopt(curl, CURLOPT_SUPPRESS_CONNECT_HEADERS, 1L);
        // Timeouts (header comment on Timeouts).
        curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, connect_ms);
        if (idle_s > 0) {
            curl_easy_setopt(curl, CURLOPT_LOW_SPEED_LIMIT, 1L);
            curl_easy_setopt(curl, CURLOPT_LOW_SPEED_TIME, idle_s);
        }
        // TLS: verification on, no OpenSSL trust store, no session reuse (a
        // resumed session would skip the Windows decision), the policy above.
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
        curl_easy_setopt(curl, CURLOPT_SSLVERSION, static_cast<long>(CURL_SSLVERSION_TLSv1_2));
        curl_easy_setopt(curl, CURLOPT_CAINFO, nullptr);
        curl_easy_setopt(curl, CURLOPT_CAPATH, nullptr);
        curl_easy_setopt(curl, CURLOPT_SSL_OPTIONS, 0L);
        curl_easy_setopt(curl, CURLOPT_SSL_SESSIONID_CACHE, 0L);
        curl_easy_setopt(curl, CURLOPT_SSL_CTX_FUNCTION, ssl_ctx_callback);
        curl_easy_setopt(curl, CURLOPT_SSL_CTX_DATA, &trust);
        // Method and body.
        if (method == "GET") {
            curl_easy_setopt(curl, CURLOPT_HTTPGET, 1L);
        } else if (method == "POST") {
            curl_easy_setopt(curl, CURLOPT_POST, 1L);
            curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body ? body->data() : "");
            curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(body ? body->size() : 0));
        } else if (method == "HEAD") {
            curl_easy_setopt(curl, CURLOPT_NOBODY, 1L);
        } else {
            // Measured: WinHTTP sends "Content-Length: 0" for a body-less POST
            // and PUT, and no length for a body-less DELETE, PATCH or OPTIONS.
            curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method.c_str());
            if (body || method == "PUT") {
                curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body ? body->data() : "");
                curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(body ? body->size() : 0));
            }
        }
        char errbuf[CURL_ERROR_SIZE] = {0};
        curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, errbuf);
        curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, header_callback);
        curl_easy_setopt(curl, CURLOPT_HEADERDATA, &h);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_callback);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &h);
        curl_easy_setopt(curl, CURLOPT_SOCKOPTFUNCTION, watch_sockopt);
        curl_easy_setopt(curl, CURLOPT_SOCKOPTDATA, &watch);
        curl_easy_setopt(curl, CURLOPT_CLOSESOCKETFUNCTION, watch_close);
        curl_easy_setopt(curl, CURLOPT_CLOSESOCKETDATA, &watch);

        bool reach_timeout = false;
        const CURLcode rc = slist_ok ? run_hop(curl, reach, watch, reach_timeout, errbuf) : CURLE_OUT_OF_MEMORY;
        (void)reach_timeout;   // the outcome is the ordinary timeout: no response, errbuf says which bound

        long connects = 0;
        long request_size = 0;
        long connect_code = 0;
        curl_easy_getinfo(curl, CURLINFO_NUM_CONNECTS, &connects);
        curl_easy_getinfo(curl, CURLINFO_REQUEST_SIZE, &request_size);
        curl_easy_getinfo(curl, CURLINFO_HTTP_CONNECTCODE, &connect_code);
        rs.connections += connects;
        rs.request_bytes += request_size;
        std::string next_url;
        if (h.final_seen && h.follow) {
            char* ru = nullptr;
            if (curl_easy_getinfo(curl, CURLINFO_REDIRECT_URL, &ru) == CURLE_OK && ru) next_url = ru;
        }
        for (curl_slist* s = slist; s; s = s->next) {
            if (s->data) SecureZeroMemory(s->data, std::strlen(s->data));
        }
        curl_slist_free_all(slist);
        curl_easy_cleanup(curl);

        rs.tls_version = h.tls_version;
        rs.tls_group = h.tls_group;
        t_last.tls_version = h.tls_version;
        t_last.tls_group = h.tls_group;

        if (!h.final_seen) {
            // No final response on this hop.
            if (trust.called && !trust.trusted) {
                rs.trust_status = trust.policy_error;
                rs.error = "tls: certificate rejected by the Windows SSL chain policy (" + hex32(trust.policy_error) + ")";
            } else if (connect_code >= 300) {
                // The proxy refused the tunnel with an HTTP answer: WinHTTP
                // surfaces that answer as the response.
                rs.received = true;
                rs.status = static_cast<unsigned long>(connect_code);
                rs.error = "proxy refused the tunnel";
                result = true;
            } else {
                rs.error = "curl " + std::to_string(static_cast<int>(rc)) + ": " + (errbuf[0] ? std::string(errbuf) : std::string(curl_easy_strerror(rc)));
            }
            break;
        }
        if (!h.follow) {
            rs.stopped = h.stopped;
            rs.complete = rc == CURLE_OK && !h.stopped;
            if (!rs.complete && !h.stopped) {
                rs.error = "curl " + std::to_string(static_cast<int>(rc)) + ": " + (errbuf[0] ? std::string(errbuf) : std::string(curl_easy_strerror(rc)));
            }
            result = true;
            break;
        }
        // A redirect this policy follows.
        if (hop + 1 > kMaxRedirects) {
            rs.error = "redirect limit";
            break;
        }
        Target next;
        if (next_url.empty() || !parse_redirect(next_url.c_str(), next)) {
            rs.error = "redirect target unusable";
            break;
        }
        const long code = h.code;
        const bool to_get = ((code == 301 || code == 302) && method == "POST") ||
                            (code == 303 && method != "GET" && method != "HEAD");
        if (to_get) {
            method = "GET";
            body = nullptr;
            drop_header(lines, "content-type");
        }
        target = next;
    }
    for (std::string& l : lines) wipe(l);
    return result && rs.received;
}

} // namespace detail

bool perform(const Request& request, Response& response, const BodySink& sink,
             const HeaderCheck& check) {
    return detail::perform_with(request, response, sink, check, detail::machine_proxy_config());
}

Handshake last_handshake() {
    return detail::t_last;
}

} // namespace virule::core::net
