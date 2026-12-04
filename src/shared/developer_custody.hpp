#pragma once
// DEVELOPER KEY CUSTODY (owner brief 2026-11-12, "Owner-Directed Completion
// Assignment", section 6: the PRESERVE half of optional account-based
// recovery; the service's half is VIRULE_BACKEND src/auth/oauth.ts
// developerCustody, migration 0037, docs/ACCOUNTS.md "Developer key
// custody"; docs/ARCHITECTURE.md "VIRULE account").
//
// While a developer is signed in here, this Client proves this computer's
// Developer Machine key (dev_machine.cred, machine_identity.hpp) to the
// service ONCE per (account, machine key, device authorization), so the account holds a proven
// record of it made BEFORE the computer can be lost:
//
//   POST /v1/account/developer-custody   (this installation's DPoP authorization)
//   {machine_key, timestamp, machine_signature} over
//   virule-developer-custody.v1|<API host>|<device id>|<machine key>|<timestamp>
//
// the developer machine binding's grammar (machine_proof.hpp): the API host
// the request goes to and this installation's device authorization.
//
// WHEN: signed in, the account ACTIVE with the ACTIVE developer capability
// (the service's last confirmed snapshot; the service re-checks), the
// snapshot names the device and the account hint, and a USABLE credential
// already exists. Never creates a credential for this (machine_identity
// public_key_hex and machine_pq sign_with_proof only read one; the sidecar is
// made for a usable credential only). A sandboxed Client (LOCALAPPDATA
// redirected, no --account-endpoint test service) never calls the real
// service: the check-in's rule (admin_install.hpp checkin_suppressed).
//
// THE RECORD (%LOCALAPPDATA%\VIRULE\client\developer_custody.json, no
// secret: the opaque account hint, the public key, the device id, the
// outcome, the ML-DSA fingerprint the hybrid custody was answered for), one
// entry per (account, key, device authorization):
//   registered | held      the service holds this key for this account; not
//                          sent again under the same sign-in (a NEW sign-in
//                          proves it again, so the service sees a fresh proof
//                          from a live device authorization)
//   held_elsewhere         409 custody_held_elsewhere: another account holds the
//                          key; recorded and not retried under that sign-in
//                          (nothing is shown: this computer keeps managing its
//                          own builds with its own key)
//   (no outcome)           not settled yet: `failures` and `next_attempt` place it on
//                          the retry ladder (the evidence delivery's steps,
//                          evidence_queue.hpp kBackoffLadder)
// Removed with the client state directory by every uninstall; a later
// registration is then answered `held` (idempotent at the service).
//
// HYBRID CUSTODY (post-quantum spec I-6, W1; owner brief 2026-12-03 items 9
// and 14; VIRULE_BACKEND src/auth/oauth.ts developerCustody, migration 0040):
// the same request carries `hybrid_proof` by the machine key AND this
// computer's ML-DSA-65 sidecar key (shared/machine_pq.hpp) over
// `virule-dev-hybrid.h1|<fpr>|<the custody message>`, so the account also
// holds the HYBRID identity (Ed25519 key + fingerprint): the only custody that
// lets one hybrid identity act for another's hybrid pins. The answer adds
// `hybrid_custody` ("registered" | "held"). The record keeps the fingerprint
// the hybrid custody was recorded for (`mldsa`), so an entry an earlier Client
// settled with the legacy proof alone is proven once more, hybrid, and a new
// sidecar is proven again. When the sidecar cannot be had (DPAPI, disk) the
// request goes EXACTLY as today, with its legacy proof alone (functional
// preservation; shared/machine_pq.hpp sign_with_optional_proof), and is
// proven once more, hybrid, when a later pass finds the sidecar.
//
// The service decides what custody authorizes (account-based recovery:
// VIRULE_BACKEND src/developer_authority.ts, docs/ACCOUNTS.md); this file
// only proves possession. Pure apart from the record
// file: the signing and the sending are injected (client/account.hpp
// deliver_custody_locked), which is what lets the whole exchange be tested
// without a credential, a network or the bridge port.

#include <algorithm>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <mutex>
#include <string>
#include <system_error>
#include <vector>

#include "shared/json_scan.hpp"

namespace vclient::developer_custody {

inline constexpr const char* kRoute = "/v1/account/developer-custody";
inline constexpr const char* kFileName = "developer_custody.json";
// The retry ladder (seconds; the last step repeats), the evidence delivery's.
inline constexpr std::int64_t kLadder[] = { 10, 60, 300, 900, 1800 };
inline constexpr std::int64_t kLadderCap = 1800;
inline constexpr size_t kMaxEntries = 32;

inline bool is_hex(const std::string& s, size_t n) {
    if (s.size() != n) return false;
    for (const char c : s) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    return true;
}

inline std::string message(const std::string& host, const std::string& device_id,
                           const std::string& machine_key, const std::string& timestamp) {
    return "virule-developer-custody.v1|" + host + "|" + device_id + "|" + machine_key + "|" + timestamp;
}

inline std::string body(const std::string& machine_key, const std::string& timestamp, const std::string& signature) {
    return "{\"machine_key\":\"" + machine_key + "\",\"timestamp\":\"" + timestamp + "\",\"machine_signature\":\"" + signature + "\"}";
}

/** The legacy body with the hybrid proof member (W1) beside its fields. */
inline std::string body_hybrid(const std::string& machine_key, const std::string& timestamp, const std::string& signature,
                               const std::string& hybrid_member) {
    std::string b = body(machine_key, timestamp, signature);
    b.pop_back();
    return b + "," + hybrid_member + "}";
}

/** The service's canonical UTC instant: YYYY-MM-DDTHH:MM:SSZ. */
inline std::string canonical_utc(std::time_t t) {
    std::tm g{};
#if defined(_WIN32)
    gmtime_s(&g, &t);
#else
    gmtime_r(&t, &g);
#endif
    char ts[32];
    std::strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &g);
    return ts;
}

inline std::int64_t backoff_seconds(std::int64_t failures) {
    const std::int64_t steps = (std::int64_t)(sizeof(kLadder) / sizeof(kLadder[0]));
    if (failures <= 0) return kLadder[0];
    return kLadder[std::min<std::int64_t>(failures - 1, steps - 1)];
}

// ------------------------------------------------------------- the record --

struct Entry {
    std::string account;      // the service's opaque account hint (32 hex)
    std::string machine_key;  // 64 hex
    std::string device;       // the device authorization (id) the proof was made under
    std::string outcome;      // "registered" | "held" | "held_elsewhere" | "" (unsettled)
    std::int64_t failures = 0;
    std::int64_t next_attempt = 0; // epoch seconds
    std::int64_t updated = 0;      // epoch seconds
    std::string mldsa;        // the ML-DSA fingerprint the HYBRID custody was answered for ("" = none yet)
};

struct Record {
    std::vector<Entry> entries;
};

inline bool settled(const Entry& e) {
    return e.outcome == "registered" || e.outcome == "held" || e.outcome == "held_elsewhere";
}

/* One entry per (account, machine key, DEVICE AUTHORIZATION). A new sign-in
   is a new device authorization (a new device id), so custody is proven
   again under it: the service then records that this key's proof is fresh
   for the account's current security state, which is what lets this
   computer act for the account's other keys after a password change or an
   account recovery (VIRULE_BACKEND src/developer_authority.ts). */
inline Entry* find(Record& r, const std::string& account, const std::string& key, const std::string& device) {
    for (auto& e : r.entries) if (e.account == account && e.machine_key == key && e.device == device) return &e;
    return nullptr;
}
inline const Entry* find(const Record& r, const std::string& account, const std::string& key, const std::string& device) {
    for (const auto& e : r.entries) if (e.account == account && e.machine_key == key && e.device == device) return &e;
    return nullptr;
}

inline std::mutex& file_mutex() {
    static std::mutex m;
    return m;
}

inline Record parse(const std::string& t) {
    Record r;
    const size_t list = t.find("\"entries\":[");
    if (list == std::string::npos) return r;
    size_t i = list;
    while (r.entries.size() < kMaxEntries) {
        const size_t b = t.find('{', i);
        if (b == std::string::npos) break;
        const size_t e = t.find('}', b);
        if (e == std::string::npos) break;
        Entry x;
        long long n = 0;
        (void)json_scan::find_string_in(t, b, e, "account", x.account);
        (void)json_scan::find_string_in(t, b, e, "machine_key", x.machine_key);
        (void)json_scan::find_string_in(t, b, e, "device", x.device);
        (void)json_scan::find_string_in(t, b, e, "outcome", x.outcome);
        (void)json_scan::find_string_in(t, b, e, "mldsa", x.mldsa);
        if (!is_hex(x.mldsa, 64)) x.mldsa.clear();
        if (json_scan::find_number_in(t, b, e, "failures", n)) x.failures = n;
        if (json_scan::find_number_in(t, b, e, "next_attempt", n)) x.next_attempt = n;
        if (json_scan::find_number_in(t, b, e, "updated", n)) x.updated = n;
        if (is_hex(x.account, 32) && is_hex(x.machine_key, 64) &&
            (x.outcome.empty() || settled(x))) {
            r.entries.push_back(x);
        }
        i = e + 1;
    }
    return r;
}

inline std::string serialize(const Record& r) {
    std::string s = "{\"version\":1,\"entries\":[";
    for (size_t i = 0; i < r.entries.size(); ++i) {
        const Entry& e = r.entries[i];
        if (i) s += ",";
        s += "{\"account\":\"" + e.account + "\",\"machine_key\":\"" + e.machine_key +
             "\",\"device\":\"" + (is_hex(e.device, 32) ? e.device : std::string()) + "\",\"outcome\":\"" + e.outcome +
             "\",\"failures\":" + std::to_string(e.failures) + ",\"next_attempt\":" + std::to_string(e.next_attempt) +
             ",\"updated\":" + std::to_string(e.updated) + ",\"mldsa\":\"" + (is_hex(e.mldsa, 64) ? e.mldsa : std::string()) +
             "\"}";
    }
    return s + "]}";
}

inline Record load(const std::filesystem::path& f) {
    if (f.empty()) return {};
    std::ifstream in(f, std::ios::binary);
    if (!in) return {};
    const std::string t((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    return parse(t);
}

inline bool save(const std::filesystem::path& f, Record r) {
    if (f.empty()) return false;
    // Bounded: the oldest entries go first (settled or not, they are
    // re-learned from the service's idempotent answer).
    if (r.entries.size() > kMaxEntries) {
        std::stable_sort(r.entries.begin(), r.entries.end(),
                         [](const Entry& a, const Entry& b) { return a.updated > b.updated; });
        r.entries.resize(kMaxEntries);
    }
    std::error_code ec;
    std::filesystem::create_directories(f.parent_path(), ec);
    const auto tmp = f.parent_path() / (f.filename().wstring() + L".tmp");
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) return false;
        const std::string body = serialize(r);
        out.write(body.data(), (std::streamsize)body.size());
        if (!out.good()) return false;
    }
    ec.clear();
    std::filesystem::rename(tmp, f, ec);
    if (ec) {
        std::filesystem::remove(tmp, ec);
        return false;
    }
    return true;
}

// ----------------------------------------------------------- the decision --

struct Inputs {
    bool suppressed = false;      // sandboxed (redirected) without a test service
    bool signed_in = false;
    std::string account_status;   // the snapshot's: must be "active"
    std::string cap_developer;    // the snapshot's: must be "active"
    std::string account_hint;     // 32 hex
    std::string device_id;        // 32 hex
};

enum class Decision {
    send,           // an attempt goes now
    suppressed,     // a sandboxed run: never the real service
    signed_out,
    not_developer,  // account not active, or no active developer capability
    no_context,     // the snapshot does not name the device or the account yet
    no_credential,  // no usable dev_machine.cred (never created for this)
    settled,        // this (account, key, device, fingerprint) is already answered for good
    waiting,        // on the retry ladder
};

inline const char* name(Decision d) {
    switch (d) {
    case Decision::send: return "send";
    case Decision::suppressed: return "suppressed";
    case Decision::signed_out: return "signed_out";
    case Decision::not_developer: return "not_developer";
    case Decision::no_context: return "no_context";
    case Decision::no_credential: return "no_credential";
    case Decision::settled: return "settled";
    case Decision::waiting: return "waiting";
    }
    return "?";
}

/** Whether an attempt goes now for `machine_key` (64 hex, "" = no usable
 *  credential) and its sidecar's `fingerprint` (64 hex; "" = unavailable, and
 *  the attempt is then today's legacy one). */
inline Decision decide(const Inputs& in, const std::string& machine_key, const std::string& fingerprint,
                       const Record& r, std::int64_t now) {
    if (in.suppressed) return Decision::suppressed;
    if (!in.signed_in) return Decision::signed_out;
    if (in.account_status != "active" || in.cap_developer != "active") return Decision::not_developer;
    if (!is_hex(in.account_hint, 32) || in.device_id.empty()) return Decision::no_context;
    if (!is_hex(machine_key, 64)) return Decision::no_credential;
    const Entry* e = find(r, in.account_hint, machine_key, in.device_id);
    // Without the sidecar: today's rule (a settled entry is done). With it: a
    // settled entry is done only once its hybrid custody is answered too.
    if (e && settled(*e) && (!is_hex(fingerprint, 64) || e->mldsa == fingerprint)) return Decision::settled;
    // A clock moved back far past the ladder's cap does not strand it.
    if (e && e->next_attempt > now && e->next_attempt - now <= kLadderCap) return Decision::waiting;
    return Decision::send;
}

/** Record the service's answer to a request that carried the hybrid proof
 *  for `fingerprint` ("" = today's legacy-only request). 200
 *  {custody:"registered"|"held"}: settled; with the hybrid proof, settled for
 *  this fingerprint only when the answer also carries
 *  hybrid_custody:"registered"|"held" (without it the hybrid proof is tried
 *  again on the ladder). 409 custody_held_elsewhere (the legacy key or
 *  the hybrid identity held by another account): settled as held_elsewhere,
 *  not retried under this sign-in. Anything else (no answer, 5xx, 429, a
 *  refusal such as clock_skew or a capability the service no longer
 *  confirms): the next ladder step. */
inline void apply_answer(Record& r, const std::string& account, const std::string& key,
                         const std::string& device, const std::string& fingerprint,
                         unsigned long status, const std::string& reply, std::int64_t now) {
    Entry* e = find(r, account, key, device);
    if (!e) {
        r.entries.push_back(Entry{ account, key, device, "", 0, 0, now, "" });
        e = &r.entries.back();
    }
    e->updated = now;
    std::string custody, hybrid;
    if (status == 200 && json_scan::find_string_in(reply, 0, reply.size(), "custody", custody) &&
        (custody == "registered" || custody == "held")) {
        e->outcome = custody;
        if (!is_hex(fingerprint, 64)) {
            e->failures = 0;
            e->next_attempt = 0;
        } else if (json_scan::find_string_in(reply, 0, reply.size(), "hybrid_custody", hybrid) &&
            (hybrid == "registered" || hybrid == "held")) {
            e->mldsa = fingerprint;
            e->failures = 0;
            e->next_attempt = 0;
        } else {
            e->failures += 1;
            e->next_attempt = now + backoff_seconds(e->failures);
        }
        return;
    }
    if (status == 409 && reply.find("\"custody_held_elsewhere\"") != std::string::npos) {
        e->outcome = "held_elsewhere";
        if (is_hex(fingerprint, 64)) e->mldsa = fingerprint;
        e->failures = 0;
        e->next_attempt = 0;
        return;
    }
    e->failures += 1;
    e->next_attempt = now + backoff_seconds(e->failures);
}

// -------------------------------------------------------------- one pass --

struct Reply {
    unsigned long status = 0; // 0 = no HTTP answer
    std::string body;
};

/** The legacy signature and, when the sidecar can be had, the hybrid proof
 *  over one custody message, from ONE load of this computer's credential
 *  (shared/machine_pq.hpp sign_with_optional_proof). */
struct HybridSigned {
    std::string machine_key;  // the Ed25519 key both are by
    std::string signature;    // 128 hex, over the custody message
    std::string member;       // "\"hybrid_proof\":{...}"; "" = today's legacy-only request
    std::string fingerprint;  // the ML-DSA key's; "" with no member
};

struct Deps {
    std::filesystem::path file;                                   // the record
    std::function<std::string()> machine_key;                     // "" = no usable credential (never creates one)
    std::function<std::string()> fingerprint;                     // the sidecar's (ensured); "" = unavailable
    std::function<bool(const std::string& message, HybridSigned& out)> sign_hybrid; // false = no credential / no signature
    std::function<Reply(const std::string& body)> send;           // POST kRoute under the DPoP authorization
    std::string host;                                             // the API host the request goes to
    std::int64_t now = 0;                                         // epoch seconds
    std::function<void(const std::string&)> log;
};

/** One delivery pass: decide, sign, send, record. Returns the decision
 *  (send = an attempt was made). Never touches the network unless send. */
inline Decision run(const Inputs& in, Deps& d) {
    // The gates that need no file or credential first: a sandboxed,
    // signed-out or non-developer run reads nothing.
    if (in.suppressed) return Decision::suppressed;
    if (!in.signed_in) return Decision::signed_out;
    if (in.account_status != "active" || in.cap_developer != "active") return Decision::not_developer;
    if (!is_hex(in.account_hint, 32) || in.device_id.empty()) return Decision::no_context;
    const std::string key = d.machine_key ? d.machine_key() : std::string();
    const std::string fpr = is_hex(key, 64) && d.fingerprint ? d.fingerprint() : std::string();
    std::lock_guard<std::mutex> lock(file_mutex());
    Record r = load(d.file);
    const Decision dec = decide(in, key, fpr, r, d.now);
    if (dec != Decision::send) return dec;
    const std::string ts = canonical_utc((std::time_t)d.now);
    HybridSigned s;
    if (!d.sign_hybrid || !d.sign_hybrid(message(d.host, in.device_id, key, ts), s) || s.machine_key != key ||
        !is_hex(s.signature, 128)) {
        return Decision::no_credential;
    }
    // The hybrid proof when one was made, else EXACTLY today's request.
    const bool hybrid_sent = !s.member.empty() && is_hex(s.fingerprint, 64);
    const std::string sent_fpr = hybrid_sent ? s.fingerprint : std::string();
    const Reply reply = d.send ? d.send(hybrid_sent ? body_hybrid(key, ts, s.signature, s.member) : body(key, ts, s.signature))
                               : Reply{};
    apply_answer(r, in.account_hint, key, in.device_id, sent_fpr, reply.status, reply.body, d.now);
    const Entry* e = find(r, in.account_hint, key, in.device_id);
    if (d.log) {
        const char* form = !hybrid_sent ? " (legacy proof only)" : (e && e->mldsa == sent_fpr) ? " (hybrid)" : " (hybrid retry later)";
        d.log(std::string("account: developer key custody: ") +
              (e && !e->outcome.empty() ? e->outcome + form : "retry later (" + std::to_string(reply.status) + ")"));
    }
    if (!save(d.file, r) && d.log) d.log("account: developer key custody: could not persist the record");
    return dec;
}

} // namespace vclient::developer_custody
