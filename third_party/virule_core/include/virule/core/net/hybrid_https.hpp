#pragma once
// Hybrid post-quantum HTTPS for VIRULE's native processes
// (docs/specs/post-quantum-cryptography.md section 8; owner brief 2026-12-03
// item 5 and its networking requirements, verbatim in
// docs/scratchpads/OWNER_PQC_IMPLEMENTATION_BRIEF_2026-12-03.md).
//
// ONE transport for every eligible native HTTP path: libcurl 8.23.0 over
// OpenSSL 3.5.10 (third_party/pqc_native, static, /MT). It replaces the
// WinHTTP block inside each helper; every helper keeps its own signature,
// size cap and status semantics. Implementation: src/core/net/hybrid_https.cpp
// (vendored byte-identical into virule-client/third_party/virule_core/).
// This header is standard C++ only, so a translation unit that merely calls
// a helper needs no OpenSSL, libcurl or Windows headers.
//
// WHAT IT GUARANTEES
//   Key exchange. ONE ClientHello offering X25519MLKEM768 first, then
//     X25519, secp256r1, secp384r1, with key shares for X25519MLKEM768 and
//     X25519; TLS 1.2 minimum. The server's choice inside that handshake is
//     the negotiation (a classical-only server negotiates classically in it).
//     After ANY failure there is no second attempt with another group list
//     or protocol version: no automatic classical retry, ever.
//   Trust. Decided INSIDE the handshake, before a single request byte is
//     sent, by the Windows chain engine and SSL policy WinHTTP/Schannel use:
//     CertGetCertificateChain over the presented chain, then
//     CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL,
//     AUTHTYPE_SERVER, the connection's host name). The connection fails
//     closed unless that call succeeds AND its dwError is 0. OpenSSL's own
//     trust store is never consulted. Revocation: no flags, because no
//     migrated WinHTTP path set WINHTTP_ENABLE_SSL_REVOCATION (WinHTTP does
//     not check server-certificate revocation by default). libcurl's
//     VERIFYPEER and VERIFYHOST stay on; its host-name check is a second,
//     independent check.
//   Proxy. The WinHTTP default proxy configuration
//     (WinHttpGetDefaultProxyConfiguration: what WINHTTP_ACCESS_TYPE_DEFAULT_PROXY
//     used) with WinHTTP's measured list and bypass rules; libcurl's
//     environment proxies (http_proxy, NO_PROXY, ...) are never used.
//   HTTP. What the WinHTTP call pattern did, measured against loopback
//     servers (tests/hybrid_tls): HTTP/1.1, identity encoding, no Accept,
//     Expect or implicit Content-Type header, WinHTTP's object-name
//     escaping, its redirect policy (Redirects below), its four timeouts.
//   Initialization. Lazy, on the first request, never from a static
//     initializer. OpenSSL is initialized with OPENSSL_INIT_NO_LOAD_CONFIG
//     before libcurl, so no openssl.cnf, OPENSSL_CONF, engine or provider
//     module is ever loaded into the process. SSLKEYLOGFILE is never
//     honoured: it is hidden from libcurl's one-time init (then restored in
//     both the Win32 and the C runtime environment) and no TLS context keeps
//     a key-log callback.

#include <cstddef>
#include <functional>
#include <string>

namespace virule::core::net {

// WinHttpSetTimeouts' four values, in milliseconds, with WinHTTP's meaning
// (resolve 0 = no separate DNS bound). Defaults are WinHTTP's own.
// Mapping, measured against WinHTTP (tests/hybrid_tls [timeouts]): name
// resolution within resolve and then the TCP connection within connect,
// exactly WinHTTP's bounds (a dead address fails when WinHTTP's did); DNS,
// TCP and the TLS handshake together within resolve + connect + receive;
// after that a transfer that moves no byte for max(send, receive) + 3 s
// fails (WinHTTP gave up on a silent server 0 to 3 s after its receive
// timeout; the transport never gives up sooner). No total-transfer timeout,
// as with WinHTTP.
struct Timeouts {
    int resolve_ms = 0;
    int connect_ms = 60000;
    int send_ms = 30000;
    int receive_ms = 30000;
};

enum class Redirects {
    // WINHTTP_OPTION_REDIRECT_POLICY_NEVER / WINHTTP_DISABLE_REDIRECTS: a 3xx
    // is the answer.
    Never,
    // WinHTTP's default policy (DISALLOW_HTTPS_TO_HTTP) as measured: 301,
    // 302, 303, 307 and 308 with a Location are followed, at most 10 times
    // (an 11th redirect fails the request with no response); POST becomes GET
    // without its body or Content-Type on 301/302/303 (303: any method but
    // GET/HEAD) and is kept on 307/308; the caller's headers are sent on
    // every hop, as WinHTTP sent them; an https -> http redirect is NOT
    // followed and is itself the answer.
    WinHttpDefault,
};

struct Request {
    std::wstring method = L"GET";
    std::wstring host;
    unsigned short port = 443;
    bool secure = true;               // https; false only for development seams
    std::wstring path = L"/";         // WinHttpOpenRequest's object name: path and query
    std::wstring user_agent;          // WinHttpOpen's agent string
    std::wstring headers;             // "Name: value\r\n" lines, as WinHttpSendRequest took them
    const std::string* body = nullptr;  // nullptr or empty: no request body
    Timeouts timeouts;
    Redirects redirects = Redirects::WinHttpDefault;
};

struct Response {
    bool received = false;            // a final HTTP response (status line and headers) arrived
    unsigned long status = 0;
    long long content_length = -1;    // the final response's Content-Length; -1 when absent
    std::string content_type;         // the final response's Content-Type, raw
    std::string location;             // the final response's Location, raw
    bool complete = false;            // the body was read to its end without a transport error
    bool stopped = false;             // the body sink or the header check stopped the transfer
    std::string tls_version;          // negotiated on the final connection ("TLSv1.3"); empty for http
    std::string tls_group;            // its key-exchange group ("X25519MLKEM768"); empty for http
    std::string error;                // short ASCII diagnostic when !received or !complete
    unsigned long trust_status = 0;   // CERT_CHAIN_POLICY_STATUS.dwError of a rejected chain (0 = none)
    long connections = 0;             // TCP connections opened, all hops
    long long request_bytes = 0;      // HTTP request bytes sent, all hops (0 = nothing was sent)
};

// Receives the final response's body as it arrives. Returning false stops the
// transfer (Response::stopped); the bytes already delivered stay delivered.
using BodySink = std::function<bool(const char* data, std::size_t size)>;

// Called once when the final response's status line and headers are
// complete, before any body byte. Returning false stops the transfer without
// reading the body (Response::stopped).
using HeaderCheck = std::function<bool(const Response& final_headers)>;

// One request, following Request::redirects. Returns Response::received.
bool perform(const Request& request, Response& response, const BodySink& sink,
             const HeaderCheck& check = {});

// The calling thread's most recent connection (empty for plain http or when
// no handshake completed), for paths that already log their outcome.
struct Handshake {
    std::string tls_version;
    std::string tls_group;
};
Handshake last_handshake();

} // namespace virule::core::net
