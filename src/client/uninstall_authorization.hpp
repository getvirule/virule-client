#pragma once
// THE UNINSTALL AUTHORIZATION, HYBRID (VIRULE docs/specs/post-quantum-
// cryptography.md sections 1 to 3 and 9).
//
// A page's Uninstall VIRULE (client/bridge.hpp, "uninstall") is authorized
// only by a fresh service statement: virule.app's same-origin
// /client/uninstall-auth (VIRULE_BACKEND src/client_service.ts) signs
//
//   virule-client-uninstall.h1|<kid>|<32 hex nonce>|<canonical UTC timestamp>
//
// under the `client` purpose hybrid key (ML-DSA-65 and Ed25519 over the
// identical bytes, both required), and the page forwards the `vh1.` token as
// `hybrid_signature` beside the unchanged legacy fields. This Client accepts
// ONLY that hybrid signature: the legacy `signature` (Ed25519 over
// `virule-client-uninstall.v1|<nonce>|<timestamp>`, which older Clients
// verify) is never consulted, so a legacy-only frame is refused exactly as
// an invalid one. The rules older Clients applied are kept: the nonce is 32
// lowercase hex, the timestamp canonical UTC within 600 seconds of local
// UTC, and the nonce single-use for this process's lifetime (consumed only
// by an authorization that verified).
//
// Lives OUTSIDE bridge.hpp on purpose: the bridge header is also compiled
// into Virule-Setup, which never links OpenSSL (setup\virule_setup.vcxproj);
// the serving Client wires `check` into the bridge (Callbacks::
// uninstall_authorized, client/main.cpp). Tests call `check_in` with their
// own key table, clock and ledger (tests\bridge_uninstall).

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <mutex>
#include <set>
#include <string>
#include <string_view>

#include "shared/hybrid_table.hpp"
#include "virule/core/launch_policy.hpp"
#include "virule/core/pqc/hybrid_signature.hpp"

namespace vclient::uninstall_authorization {

namespace pqc = virule::core::pqc;

inline constexpr const char* kPrefix = "virule-client-uninstall.h1";
inline constexpr std::int64_t kFreshnessSeconds = 600;

enum class Verdict {
    Accepted,
    NoHybridSignature,  // a legacy-only authorization (an older page or service)
    Malformed,          // nonce, timestamp or token grammar
    Stale,              // timestamp more than 600 s from local UTC
    Invalid,            // the hybrid signature does not verify as a `client` document
    Replayed,           // the nonce was already accepted in this process
};

inline const char* verdict_name(Verdict v) {
    switch (v) {
        case Verdict::Accepted:          return "accepted";
        case Verdict::NoHybridSignature: return "no hybrid signature";
        case Verdict::Malformed:         return "malformed";
        case Verdict::Stale:             return "stale";
        case Verdict::Invalid:           return "signature invalid";
        case Verdict::Replayed:          return "replayed";
    }
    return "unknown";
}

// The exact signed message for the token's kid.
inline std::string message(std::string_view kid, const std::string& nonce,
                           const std::string& timestamp) {
    return std::string(kPrefix) + "|" + std::string(kid) + "|" + nonce + "|" + timestamp;
}

// Nonces accepted so far (replay protection, per process lifetime).
class NonceLedger {
public:
    // True the first time a nonce is offered; false for a replay.
    bool consume(const std::string& nonce) {
        std::lock_guard<std::mutex> lock(mutex_);
        return used_.insert(nonce).second;
    }

private:
    std::mutex mutex_;
    std::set<std::string> used_;
};

inline Verdict check_in(const pqc::KeyEntry* table, std::size_t count,
                        const std::string& nonce, const std::string& timestamp,
                        const std::string& hybrid_signature, std::int64_t now,
                        NonceLedger& ledger) {
    namespace lp = virule::core::launch_policy;
    if (nonce.size() != 32 ||
        nonce.find_first_not_of("0123456789abcdef") != std::string::npos) {
        return Verdict::Malformed;
    }
    if (hybrid_signature.empty()) return Verdict::NoHybridSignature;
    pqc::TokenParts parts;
    if (!pqc::parse_token(hybrid_signature, parts)) return Verdict::Malformed;
    std::int64_t ts = 0;
    if (!lp::parse_canonical_utc_timestamp(timestamp, ts)) return Verdict::Malformed;
    if (ts > now + kFreshnessSeconds || ts < now - kFreshnessSeconds) return Verdict::Stale;
    // The kid comes from the token; the verifier still requires it to name a
    // `client` key of THIS build's table and to equal the message's kid.
    if (pqc::verify_hybrid_in(table, count, pqc::Purpose::Client,
                              message(parts.kid, nonce, timestamp), hybrid_signature) !=
        pqc::HybridResult::Valid) {
        return Verdict::Invalid;
    }
    if (!ledger.consume(nonce)) return Verdict::Replayed;
    return Verdict::Accepted;
}

inline NonceLedger& process_ledger() {
    static NonceLedger ledger;
    return ledger;
}

// This build's own table (shared/hybrid_table.hpp), the local clock and
// this process's ledger.
inline Verdict check(const std::string& nonce, const std::string& timestamp,
                     const std::string& hybrid_signature) {
    return check_in(hybrid_table::data(), hybrid_table::size(), nonce, timestamp,
                    hybrid_signature, static_cast<std::int64_t>(time(nullptr)),
                    process_ledger());
}

} // namespace vclient::uninstall_authorization
