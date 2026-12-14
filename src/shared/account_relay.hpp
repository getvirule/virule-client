#pragma once
// THE EVALUATION RELAY'S GRAMMAR (client/account.hpp api_call): what the
// Admin may ask this installation to call on its behalf, and how the
// service's answer is handed back. Pure string work with no dependencies,
// so it is unit-tested on its own (tests/account_relay).
//
// The relay reaches EXACTLY the Admin's own requests of the two path
// families of the VIRULE API, /v1/evaluations and /v1/assignments
// (VIRULE_BACKEND docs/EVALUATIONS.md), with GET or POST (admin_route_ok),
// the evaluator's contractor PAYMENTS included (/v1/assignments/payments...,
// owner brief 2026-11-06; VIRULE_BACKEND docs/PAYMENTS.md): exact routes,
// never "any GET". Everything else is refused before a token is touched.
//
// THE CLIENT'S OWN DRIVERS' ROUTES ARE NEVER RELAYED (owner decision
// 2026-11-02, "no lower-level bypass"): the evaluator credential for THIS
// machine's key, the signed runtime report, the security incidents, the
// download and its verified receipt, the upload sessions, the evidence
// packages, early completion and the report are made only by the Client's
// own code (client/transfers.hpp, runtime_report.hpp, evidence delivery),
// which is where their scan, verification and machine binding happen. A
// local program reaching this bridge cannot make them with the account's
// authorization instead.

#include <string>
#include <vector>

#include "shared/json_scan.hpp"

namespace vclient::account_relay {

/** /v1/evaluations or /v1/assignments, then at most four "/segment" parts
 *  of [A-Za-z0-9_-]. No query, no fragment, no dot segment, no other family. */
inline bool path_ok(const std::string& path) {
    static const std::string kFamilies[] = { "/v1/evaluations", "/v1/assignments" };
    const std::string* family = nullptr;
    for (const auto& f : kFamilies) {
        if (path.compare(0, f.size(), f) == 0) family = &f;
    }
    if (!family) return false;
    const std::string rest = path.substr(family->size());
    int segments = 0;
    size_t i = 0;
    while (i < rest.size()) {
        if (rest[i] != '/') return false;
        size_t j = i + 1;
        while (j < rest.size() && rest[j] != '/') {
            const char c = rest[j];
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-')) {
                return false;
            }
            ++j;
        }
        if (j == i + 1 || ++segments > 4) return false;
        i = j;
    }
    return true;
}

/** The request body: the message's LAST field, `"body":{...}`, taken as raw
 *  JSON up to the message's own closing brace (the service validates it).
 *  "{}" when absent or not an object. */
inline std::string body_of(const std::string& message) {
    const size_t at = message.find("\"body\":");
    if (at == std::string::npos) return "{}";
    const size_t vb = at + 7;
    if (message.size() < vb + 3 || message[vb] != '{' || message.back() != '}' ||
        message[message.size() - 2] != '}') {
        return "{}";
    }
    return message.substr(vb, message.size() - 1 - vb);
}

/** THE ADMIN'S REQUESTS, AND ONLY THEM (owner decision 2026-11-02): the
 *  exact set the Admin UI makes (admin_ui src/ui/evaluations/evaluationState.ts,
 *  src/ui/assignments/assignmentState.ts, EvaluatorSupport.tsx). `path` has
 *  already passed path_ok. An id is 32 lowercase hex, as the service routes
 *  it (VIRULE_BACKEND src/evaluations/developer.ts, evaluator.ts). */
inline bool is_id(const std::string& s) {
    if (s.size() != 32) return false;
    for (const char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

/** 1 to 9999, no leading zero: where an invoice's lines continue (the
 *  `next_offset` the service gave; VIRULE_BACKEND src/payments/contractor_routes.ts). */
inline bool is_line_offset(const std::string& s) {
    if (s.empty() || s.size() > 4 || s[0] == '0') return false;
    for (const char c : s) {
        if (c < '0' || c > '9') return false;
    }
    return true;
}

/** THE EVALUATOR'S CONTRACTOR PAYMENTS (owner brief 2026-11-06): their own
 *  earnings, invoices and payments, the invoice document, and the explicit
 *  approval and submission of one invoice version. `rest` is the path's
 *  segments after "payments". Nothing here can write an amount or a line:
 *  the service has no such route. */
inline bool payments_route_ok(const std::string& method, const std::vector<std::string>& rest) {
    const size_t n = rest.size();
    if (method == "GET") {
        if (n == 0) return true;                                              // the Payments view
        if (n == 2 && rest[0] == "older") return is_id(rest[1]);              // older invoices
        if (n >= 2 && rest[0] == "invoices" && is_id(rest[1])) {
            if (n == 2) return true;                                          // one invoice
            if (n == 3) return rest[2] == "document" || is_line_offset(rest[2]); // its document; its lines from an offset
        }
        return false;
    }
    if (method != "POST") return false;
    return n == 3 && rest[0] == "invoices" && is_id(rest[1]) && rest[2] == "submit";
}

inline bool admin_route_ok(const std::string& method, const std::string& path) {
    std::vector<std::string> seg;
    for (size_t i = 1; i <= path.size();) {
        const size_t j = path.find('/', i);
        seg.push_back(path.substr(i, (j == std::string::npos ? path.size() : j) - i));
        if (j == std::string::npos) break;
        i = j + 1;
    }
    // seg[0] == "v1", seg[1] == the family.
    if (seg.size() < 2 || seg[0] != "v1") return false;
    const bool dev = seg[1] == "evaluations";
    const size_t n = seg.size() - 2;
    const auto at = [&](size_t k) -> const std::string& { return seg[k + 2]; };
    if (!dev && n >= 1 && at(0) == "payments") {
        return payments_route_ok(method, std::vector<std::string>(seg.begin() + 3, seg.end()));
    }
    if (method == "GET") {
        if (n == 0) return true;   // the developer view, the evaluator workspace
        // Whether public purchasing is open (owner answer 2026-12-14, second
        // round): the one PUBLIC route (is_public), relayed signed in or out.
        if (dev && n == 1 && at(0) == "availability") return true;
        // A Stripe Checkout's state (owner brief 2026-11-10): the developer's
        // VIRULE Desktop reads it while the hosted payment page is open; the
        // service, never the browser's return, decides that it was paid.
        return dev && n == 2 && at(0) == "checkouts" && is_id(at(1));
    }
    if (method != "POST") return false;
    if (dev) {
        // A purchase: the simulated settlement (staging) or a Stripe Checkout
        // the service prices and creates (owner brief 2026-11-10).
        // The QUOTE (owner brief 2026-12-14, complimentary evaluations and
        // coupons): whether public purchasing is open and what a purchase with
        // a code would cost, as the service prices it. It writes nothing and
        // buys nothing, so it is NOT a purchase (is_purchase): no readiness
        // gate stands before it.
        if (n == 1) return at(0) == "purchases" || at(0) == "checkouts" || at(0) == "seen" || at(0) == "quote";
        if (n == 2) return (at(0) == "games" && is_id(at(1))) || (is_id(at(0)) && at(1) == "rating");   // the profile; a rating
        if (n == 3) {
            if (at(0) == "checkouts" && is_id(at(1)) && at(2) == "cancel") return true;                // stop an unpaid Checkout
            return at(0) == "games" && is_id(at(1)) && at(2) == "build";                               // the build record
        }
        return false;
    }
    if (n == 1) return at(0) == "preferences" || at(0) == "support";
    // The evaluator's explicit Resume of an assignment ready to resume (owner
    // brief 2026-11-05): relayed, then this computer verifies the cleared
    // build again before anything of it runs (client/account.hpp `api_call`,
    // on_resumed; owner decision 2026-11-05: its CURRENT verification decides).
    if (n == 2) return (at(0) == "offers" && at(1) == "open") || (is_id(at(0)) && at(1) == "resume");
    if (n == 3) {
        // The evaluator's OK of the one-time security end notice (2026-11-05),
        // and of the one-time notice of an evaluation a financial hold on its
        // developer ended (owner brief 2026-11-10).
        if (is_id(at(0)) && at(1) == "security" && at(2) == "seen") return true;
        if (is_id(at(0)) && at(1) == "ended" && at(2) == "seen") return true;
        return at(0) == "offers" && is_id(at(1)) &&
               (at(2) == "close" || at(2) == "accept" || at(2) == "reject" || at(2) == "decline");
    }
    return false;
}

/** THE ACCOUNT THE CALLER EXPECTS (owner brief 2026-11-15, item 8: "Purchase
 *  information must never cross account boundaries"). VIRULE Desktop names
 *  the account it believes is signed in here (the email this Client reported
 *  to it); api_call refuses the call, before any token is touched, when this
 *  installation's account is another one now, so an answer of one account can
 *  never be shown on another account's screen in the window before Desktop
 *  reads the change. A plausible email only: 3 to 254 characters, no
 *  control character, quote, backslash or space. */
inline bool account_ok(const std::string& s) {
    if (s.size() < 3 || s.size() > 254 || s.find('@') == std::string::npos) return false;
    for (const unsigned char c : s) {
        if (c < 0x21 || c == '"' || c == '\\' || c == 0x7f) return false;
    }
    return true;
}

/** Two account emails name the same account (ASCII case-insensitive, as the
 *  service stores them in lower case). */
inline bool same_account(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        const char x = (a[i] >= 'A' && a[i] <= 'Z') ? (char)(a[i] - 'A' + 'a') : a[i];
        const char y = (b[i] >= 'A' && b[i] <= 'Z') ? (char)(b[i] - 'A' + 'a') : b[i];
        if (x != y) return false;
    }
    return true;
}

/** One relay request as the Client reads it: the method, the path, (for
 *  a POST) the raw body, and the account the caller expects (`account`,
 *  present only when the message named one). `ok` false = refused before a
 *  token is touched. */
struct Request {
    bool ok = false;
    std::string method;
    std::string path;
    std::string body;
    bool has_account = false;
    std::string account;
};

inline Request parse(const std::string& message) {
    Request r;
    if (!json_scan::find_string_in(message, 0, message.size(), "method", r.method) ||
        !json_scan::find_string_in(message, 0, message.size(), "path", r.path) ||
        (r.method != "GET" && r.method != "POST") || !path_ok(r.path) || !admin_route_ok(r.method, r.path)) {
        return Request{};
    }
    if (r.method == "POST") r.body = body_of(message);
    // The expected account is read ONLY from the envelope, before the body
    // (which is the message's last field and the caller's free JSON): a field
    // of the same name inside a body never stands for it. Named but not a
    // plausible email: refused, never taken as "no account named".
    const size_t body_at = message.find("\"body\":");
    const size_t head_end = body_at == std::string::npos ? message.size() : body_at;
    if (message.find("\"account\":", 0) < head_end) {
        if (!json_scan::find_string_in(message, 0, head_end, "account", r.account) || !account_ok(r.account)) return Request{};
        r.has_account = true;
    }
    r.ok = true;
    return r;
}

/** THE PURCHASE (owner decision 2026-11-02): the one request that buys
 *  evaluations, exactly as the service routes it (VIRULE_BACKEND
 *  src/evaluations/developer.ts, `rest === "/purchases"`, POST). Decided on
 *  the PARSED request, which is exactly what api_call would send, so no
 *  spelling of the message reaches the purchase without being recognized. */
inline bool is_purchase(const Request& r) {
    // A Stripe Checkout's creation is a purchase too (owner brief 2026-11-10):
    // the same readiness gate decides it before anything is sent.
    return r.ok && r.method == "POST" && (r.path == "/v1/evaluations/purchases" || r.path == "/v1/evaluations/checkouts");
}

/** THE ONE PUBLIC REQUEST (owner answer 2026-12-14, second round: "Make public
 *  purchasing availability readable without signing in. ... Code validation
 *  and redemption remain authenticated."): GET /v1/evaluations/availability,
 *  exactly, which the service answers with one boolean and nothing of any
 *  account. api_call sends it WITHOUT this installation's authorization (no
 *  token, no DPoP proof, no device key), signed in or out, so it can never
 *  carry the account's authority anywhere. Every other request, the quote
 *  and the purchase included, still needs the signed-in account. Decided on
 *  the PARSED request, as is_purchase is. */
inline bool is_public(const Request& r) {
    return r.ok && r.method == "GET" && r.path == "/v1/evaluations/availability";
}

/** POST /v1/assignments/<id>/resume: the assignment id, else "". */
inline std::string resume_assignment(const Request& r) {
    static const std::string kPrefix = "/v1/assignments/";
    static const std::string kSuffix = "/resume";
    if (!r.ok || r.method != "POST" || r.path.size() != kPrefix.size() + 32 + kSuffix.size()) return "";
    if (r.path.compare(0, kPrefix.size(), kPrefix) != 0 || r.path.compare(kPrefix.size() + 32, kSuffix.size(), kSuffix) != 0) return "";
    const std::string id = r.path.substr(kPrefix.size(), 32);
    return is_id(id) ? id : "";
}

/** The service's body trimmed of surrounding whitespace when it is a JSON
 *  object, otherwise "null": nothing but an object is passed on. */
inline std::string object_or_null(const std::string& body) {
    const auto blank = [](char c) { return c == ' ' || c == '\n' || c == '\r' || c == '\t'; };
    size_t b = 0, e = body.size();
    while (b < e && blank(body[b])) ++b;
    while (e > b && blank(body[e - 1])) --e;
    if (e > b && body[b] == '{' && body[e - 1] == '}') return body.substr(b, e - b);
    return "null";
}

/** The relay's answer for an HTTP status and the service's body. `account`
 *  is the account the call was MADE under (the email whose authorization
 *  sent it, read under the token lock; owner brief 2026-11-15 item 8): VIRULE
 *  Desktop applies an answer only when it names the account Desktop expects,
 *  so an answer without it (a Client before 0.9.35) or of another account is
 *  never taken as this account's. Omitted only when empty. */
inline std::string answer(unsigned long status, const std::string& body, const std::string& account = std::string()) {
    return "{\"type\":\"account_api\",\"status\":" + std::to_string(status) +
           (account.empty() ? std::string() : ",\"account\":\"" + json_scan::json_escape(account) + "\"") +
           ",\"body\":" + object_or_null(body) + "}";
}

/** The relay's answer when there was no HTTP answer at all. `account_changed`:
 *  the caller named another account than this installation holds now, and
 *  nothing was sent. */
inline std::string failure(const char* error) {
    return std::string("{\"type\":\"account_api\",\"status\":0,\"error\":\"") + error + "\"}";
}

/** The relay's answer when THIS COMPUTER cannot buy an evaluation
 *  (shared/evaluation_purchase_readiness.hpp): nothing was sent, so there
 *  is no HTTP status; `reason` is the readiness code and `message` the
 *  sentence for the person. `message` is the owner's fixed copy, never
 *  caller input, and is quoted as JSON. */
inline std::string not_ready(const std::string& reason_json, const std::string& message_json) {
    return "{\"type\":\"account_api\",\"status\":0,\"error\":\"not_ready\",\"reason\":" + reason_json +
           ",\"message\":" + message_json + "}";
}

/** The relay's answer when THIS COMPUTER refused to resume (Client 0.9.24
 *  only, its permanent per-revision refusal; since 0.9.25 the Client never
 *  answers it: the Resume is relayed and the cleared build verified again,
 *  owner decision 2026-11-05). Kept as the documented shape a VIRULE Desktop
 *  still understands. */
inline std::string refused_here(unsigned long status, const std::string& message_json) {
    return "{\"type\":\"account_api\",\"status\":0,\"error\":\"refused_here\",\"reported\":" +
           std::string(status == 200 ? "true" : "false") + ",\"message\":" + message_json + "}";
}

/** The largest answer handed back (inside the bridge's local frame bound). */
inline constexpr size_t kMaxAnswerBytes = 59000;

} // namespace vclient::account_relay
