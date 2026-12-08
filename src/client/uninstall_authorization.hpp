#pragma once
// THE UNINSTALL AUTHORIZATION, CHALLENGE-BOUND AND HYBRID (VIRULE
// docs/specs/post-quantum-cryptography.md sections 1 to 3 and 9; owner
// request 2026-12-08, docs/sows/SOW_UNINSTALL_AUTHORIZATION_BINDING_2026-12-08.md).
//
// A page's Uninstall VIRULE (client/bridge.hpp) runs in three steps:
//   1. the page asks THIS Client process for a challenge
//      ({"type":"uninstall_challenge"}): 32 bytes from the OS CSPRNG, as 64
//      lowercase hex, held only in this process's memory, valid
//      kChallengeSeconds by the monotonic clock, at most kMaxChallenges
//      outstanding (the oldest dropped);
//   2. virule.app's same-origin /client/uninstall-auth (VIRULE_BACKEND
//      src/client_service.ts), given that challenge and the person's choice,
//      signs
//        virule-client-uninstall.h2|<kid>|<challenge>|<keep|delete>|<timestamp>
//      under the `client` purpose hybrid key (ML-DSA-65 and Ed25519 over the
//      identical bytes, both required);
//   3. the page forwards it; `check` CONSUMES the challenge at its first
//      presentation, whatever the outcome, then requires it to be live, the
//      choice parsed once by the bridge (the value the uninstall then uses),
//      the timestamp canonical and within kFreshnessSeconds, and the token a
//      valid `client` document of this build's table over that exact message.
//
// What this proves: the VIRULE service issued this authorization, for this
// challenge of this process and for this choice, recently. It is NOT consent:
// consent is the person's own Uninstall VIRULE action on the allowed-origin
// page (the bridge's origin policy is the boundary; a local process could
// fake an Origin, but it already holds the user's rights). Because the
// challenge lives only in the issuing process, an authorization cannot be
// reused after a restart or a reinstallation, on another machine, or twice
// (consumption is atomic). Frames without a challenge, the older `.h1` and
// legacy forms that older Clients still accept, are refused: no downgrade.
//
// Lives OUTSIDE bridge.hpp on purpose: the bridge header is also compiled
// into Virule-Setup, which never links OpenSSL (setup\virule_setup.vcxproj)
// and wires neither the challenge source nor the check; the serving Client
// wires both (client/main.cpp). Tests call `check_in` with their own key
// table, clocks and store (tests\bridge_uninstall).

#include <windows.h>
#include <bcrypt.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <deque>
#include <mutex>
#include <string>
#include <string_view>

#include "shared/hybrid_table.hpp"
#include "virule/core/launch_policy.hpp"
#include "virule/core/pqc/hybrid_signature.hpp"

#pragma comment(lib, "bcrypt.lib")

namespace vclient::uninstall_authorization {

namespace pqc = virule::core::pqc;

inline constexpr const char* kPrefix = "virule-client-uninstall.h2";
inline constexpr std::int64_t kFreshnessSeconds = 600;
inline constexpr std::int64_t kChallengeSeconds = 120;
inline constexpr std::size_t kMaxChallenges = 8;

enum class Verdict {
    Accepted,
    UnknownChallenge,   // absent, malformed, never issued here, already consumed, or dropped
    ChallengeExpired,   // issued here, older than kChallengeSeconds (now consumed)
    MalformedChoice,    // delete_data missing, duplicated or not exactly true/false
    NoHybridSignature,  // no token at all
    Malformed,          // timestamp or token grammar
    Stale,              // timestamp more than kFreshnessSeconds from local UTC
    Invalid,            // the hybrid signature does not verify as a `client` document over this message
};

inline const char* verdict_name(Verdict v) {
    switch (v) {
        case Verdict::Accepted:          return "accepted";
        case Verdict::UnknownChallenge:  return "unknown or consumed challenge";
        case Verdict::ChallengeExpired:  return "challenge expired";
        case Verdict::MalformedChoice:   return "malformed delete_data";
        case Verdict::NoHybridSignature: return "no hybrid signature";
        case Verdict::Malformed:         return "malformed";
        case Verdict::Stale:             return "stale";
        case Verdict::Invalid:           return "signature invalid";
    }
    return "unknown";
}

// The exact signed message for the token's kid.
inline std::string message(std::string_view kid, const std::string& challenge, bool delete_data,
                           const std::string& timestamp) {
    return std::string(kPrefix) + "|" + std::string(kid) + "|" + challenge + "|" +
           (delete_data ? "delete" : "keep") + "|" + timestamp;
}

inline bool is_challenge_grammar(const std::string& c) {
    return c.size() == 64 && c.find_first_not_of("0123456789abcdef") == std::string::npos;
}

// The challenges this process issued and has not yet seen presented.
// Times are seconds on a monotonic clock (immune to wall-clock changes).
class ChallengeStore {
public:
    // Records a new challenge; the oldest is dropped beyond kMaxChallenges.
    void add(const std::string& challenge, std::int64_t now_mono) {
        std::lock_guard<std::mutex> lock(mutex_);
        live_.push_back({ challenge, now_mono });
        while (live_.size() > kMaxChallenges) live_.pop_front();
    }
    // Removes the challenge whatever happens next. True with its issue time
    // when it was live here; false for anything else.
    bool take(const std::string& challenge, std::int64_t& issued_mono) {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto it = live_.begin(); it != live_.end(); ++it) {
            if (it->value == challenge) {
                issued_mono = it->issued;
                live_.erase(it);
                return true;
            }
        }
        return false;
    }

private:
    struct Entry { std::string value; std::int64_t issued; };
    std::mutex mutex_;
    std::deque<Entry> live_;
};

// 32 bytes from the OS CSPRNG as 64 lowercase hex; "" on failure.
inline std::string random_challenge() {
    unsigned char b[32];
    if (BCryptGenRandom(nullptr, b, sizeof(b), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) return "";
    static const char* hex = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (unsigned char c : b) { out += hex[c >> 4]; out += hex[c & 15]; }
    SecureZeroMemory(b, sizeof(b));
    return out;
}

inline std::string issue_in(ChallengeStore& store, std::int64_t now_mono) {
    const std::string c = random_challenge();
    if (!c.empty()) store.add(c, now_mono);
    return c;
}

// delete_data: the bridge's single parse (-1 malformed, 0 keep, 1 delete).
inline Verdict check_in(const pqc::KeyEntry* table, std::size_t count,
                        const std::string& challenge, int delete_data,
                        const std::string& timestamp, const std::string& hybrid_signature,
                        std::int64_t now_utc, std::int64_t now_mono, ChallengeStore& store) {
    namespace lp = virule::core::launch_policy;
    // FIRST PRESENTATION CONSUMES: nothing below can be retried with it.
    std::int64_t issued = 0;
    if (!is_challenge_grammar(challenge) || !store.take(challenge, issued)) return Verdict::UnknownChallenge;
    if (now_mono - issued > kChallengeSeconds || now_mono < issued) return Verdict::ChallengeExpired;
    if (delete_data != 0 && delete_data != 1) return Verdict::MalformedChoice;
    if (hybrid_signature.empty()) return Verdict::NoHybridSignature;
    pqc::TokenParts parts;
    if (!pqc::parse_token(hybrid_signature, parts)) return Verdict::Malformed;
    std::int64_t ts = 0;
    if (!lp::parse_canonical_utc_timestamp(timestamp, ts)) return Verdict::Malformed;
    if (ts > now_utc + kFreshnessSeconds || ts < now_utc - kFreshnessSeconds) return Verdict::Stale;
    // The kid comes from the token; the verifier still requires it to name a
    // `client` key of THIS build's table and to equal the message's kid.
    if (pqc::verify_hybrid_in(table, count, pqc::Purpose::Client,
                              message(parts.kid, challenge, delete_data == 1, timestamp),
                              hybrid_signature) != pqc::HybridResult::Valid) {
        return Verdict::Invalid;
    }
    return Verdict::Accepted;
}

inline ChallengeStore& process_store() {
    static ChallengeStore store;
    return store;
}

inline std::int64_t mono_seconds() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::steady_clock::now().time_since_epoch()).count();
}

// This process's challenge source (Callbacks::uninstall_challenge).
inline std::string issue_challenge() {
    return issue_in(process_store(), mono_seconds());
}

// This build's own table (shared/hybrid_table.hpp), the local clocks and
// this process's store (Callbacks::uninstall_authorized).
inline Verdict check(const std::string& challenge, int delete_data, const std::string& timestamp,
                     const std::string& hybrid_signature) {
    return check_in(hybrid_table::data(), hybrid_table::size(), challenge, delete_data, timestamp,
                    hybrid_signature, static_cast<std::int64_t>(time(nullptr)), mono_seconds(),
                    process_store());
}

} // namespace vclient::uninstall_authorization
