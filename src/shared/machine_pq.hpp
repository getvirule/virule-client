#pragma once
// THIS MACHINE'S ML-DSA-65 KEY, as the VIRULE Client uses it
// (VIRULE/docs/specs/post-quantum-cryptography.md section 4; owner brief
// 2026-12-03, items 9 and 14, answer 3).
//
// THE SIDECAR. The installation's ML-DSA-65 key lives in
// security\dev_machine_pq.cred beside dev_machine.cred, bound to the Ed25519
// key that file holds, its 32-byte seed under DPAPI CurrentUser with
// dev_machine.cred's own install id as the entropy. The format, the creation
// rules (create only when ABSENT, temporary file moved into place without
// replace, re-read after creating or losing the race, a sidecar naming
// another key or malformed set aside and never deleted) and the DPAPI rule (a
// DPAPI failure is NEVER a reason to regenerate) are the shared core's
// (virule/core/pqc/machine_pq_identity.hpp, vendored byte-identical from
// v2_mvp). VIRULE Desktop, this Client and the wrapper all read the same file.
//
// dev_machine.cred IS NEVER TOUCHED HERE: nothing in this header creates,
// rewrites or replaces it (machine_identity::ensure stays the only creator,
// and only where it already was). The sidecar is made only for a credential
// that is already usable on this machine.
//
// HYBRID PROOFS (spec W1). A request keeps every legacy proof field and adds
// `hybrid_proof` = {mldsa65_public_key, ed25519_signature, mldsa65_signature}
// over `virule-dev-hybrid.h1|<ML-DSA fingerprint>|<the legacy proof message>`.
// sign_with_proof makes the legacy signature AND the hybrid proof from ONE
// load of the credential, so both are by the same key even if VIRULE Desktop
// replaces the credential meanwhile.
//
// WITHOUT THE SIDECAR (FUNCTIONAL PRESERVATION; the orchestrator's direction
// of 2026-12-03, the Desktop's identical rule). When the sidecar cannot be
// had (DPAPI refused, nothing could be written) it is NEVER regenerated
// (spec section 4), and:
//   - a request that exists today and only GAINS a hybrid proof goes exactly
//     as today, with its legacy proof alone (sign_with_optional_proof): the
//     service decides what such a request can obtain (a legacy-only proof
//     never yields a hybrid document; the one-time rollover converts a
//     legacy QA binding only if the binding existed when this machine
//     enrolled, so a legacy binding made after the enrollment stays legacy
//     until a fresh redemption with a working sidecar);
//   - a request that exists only to obtain a hybrid document (the rollover,
//     /v1/qa/credential, the hybrid evaluator bind and ticket) is skipped
//     and tried again later (sign_with_proof, sign_rollover).
// Nothing here logs a key, a seed or a signature.

#include <cstring>
#include <filesystem>
#include <functional>
#include <mutex>
#include <string>

#include "shared/logging.hpp"
#include "shared/machine_identity.hpp"
#include "virule/core/dev_machine_proof.hpp"
#include "virule/core/pqc/hybrid_proof.hpp"
#include "virule/core/pqc/machine_pq_identity.hpp"
#include "virule/core/pqc/openssl_crypto.hpp"

namespace vclient::machine_pq {

namespace dmp = virule::core::dev_machine::proof;
namespace pqc = virule::core::pqc;
namespace pqm = virule::core::pqc::machine;

enum class Status {
    Ok,
    NoIdentity,   // no usable dev_machine.cred (never created here)
    Unavailable,  // the sidecar could not be loaded or created (DPAPI, disk)
    SignFailed,   // a signature could not be made
};

inline const char* status_name(Status s) {
    switch (s) {
    case Status::Ok:          return "ok";
    case Status::NoIdentity:  return "no_identity";
    case Status::Unavailable: return "sidecar_unavailable";
    case Status::SignFailed:  return "sign_failed";
    }
    return "?";
}

// The directory dev_machine.cred lives in (the exact resolution every reader
// of that file uses), which is where its sidecar lives.
inline std::filesystem::path security_dir() {
    const auto cred = dmp::local_credential_path();
    return cred.empty() ? cred : cred.parent_path();
}

namespace detail {

// Ensure the sidecar for an already loaded credential. Caller holds
// machine_identity::mutex().
inline Status ensure_for(const dmp::CredentialFields& c, pqm::Identity& out) {
    const auto dir = security_dir();
    if (dir.empty()) return Status::Unavailable;
    std::string why;
    const pqm::LoadResult r = pqm::ensure(dir, c.public_key_hex, c.install_id, out, &why);
    if (r == pqm::LoadResult::Ok) return Status::Ok;
    // The outcome names only states (absent, malformed, unprotect_failed...).
    log::client("machine identity: the ML-DSA key is unavailable (" + why + ")");
    return Status::Unavailable;
}

} // namespace detail

/** Ensure this machine's ML-DSA sidecar exists for its CURRENT usable
 *  credential. Never creates dev_machine.cred. `fingerprint_out` (optional)
 *  receives the sidecar's fingerprint. */
inline Status ensure_sidecar(std::string* fingerprint_out = nullptr, std::string* ed25519_public_out = nullptr) {
    std::lock_guard<std::mutex> lock(machine_identity::mutex());
    dmp::CredentialFields c{};
    if (!machine_identity::load_usable(c, nullptr)) return Status::NoIdentity;
    pqm::Identity pq;
    const Status s = detail::ensure_for(c, pq);
    if (s == Status::Ok) {
        if (fingerprint_out) *fingerprint_out = pq.fingerprint;
        if (ed25519_public_out) *ed25519_public_out = c.public_key_hex;
    }
    return s;
}

struct Signed {
    std::string public_key_hex;     // the Ed25519 key both signatures are by (64 hex)
    std::string legacy_message;     // what the legacy signature covers
    std::string legacy_signature;   // 128 lowercase hex
    std::string fingerprint;        // the ML-DSA key's (64 hex)
    std::string mldsa65_public_key; // base64url, 1952 bytes
    std::string hybrid_member;      // "\"hybrid_proof\":{...}" (no leading comma)
};

/**
 * ONE load of the credential: the legacy message (built from the loaded
 * public key), its Ed25519 signature, and the hybrid proof over it by both
 * keys. `build_legacy(public_key_hex)` returns the route's legacy proof
 * message.
 */
inline Status sign_with_proof(const std::function<std::string(const std::string&)>& build_legacy, Signed& out) {
    out = Signed{};
    std::lock_guard<std::mutex> lock(machine_identity::mutex());
    dmp::CredentialFields c{};
    unsigned char seed[32];
    if (!machine_identity::load_usable(c, seed)) return Status::NoIdentity;
    struct Wipe { unsigned char* p; ~Wipe() { dmp::detail::secure_zero(p, 32); } } wipe{ seed };
    unsigned char pk[32];
    if (!dmp::detail::hex_to_bytes(c.public_key_hex, pk, 32)) return Status::NoIdentity;
    pqm::Identity pq;
    const Status s = detail::ensure_for(c, pq);
    if (s != Status::Ok) return s;
    const std::string legacy = build_legacy ? build_legacy(c.public_key_hex) : std::string();
    if (legacy.empty()) return Status::SignFailed;
    unsigned char sig[64];
    dmp::detail::sign_detached(seed, pk, reinterpret_cast<const unsigned char*>(legacy.data()), legacy.size(), sig);
    pqc::HybridProof proof;
    if (!pqc::make_hybrid_proof(legacy, seed, pk, pq, proof)) return Status::SignFailed;
    out.public_key_hex = c.public_key_hex;
    out.legacy_message = legacy;
    out.legacy_signature = dmp::detail::to_hex(sig, sizeof(sig));
    out.fingerprint = pq.fingerprint;
    out.mldsa65_public_key = proof.mldsa65_public_key;
    out.hybrid_member = pqc::hybrid_proof_json_member(proof);
    return Status::Ok;
}

/**
 * A request that exists today and only GAINS a hybrid proof (the QA
 * redemption, the developer key custody): the hybrid proof when the sidecar
 * can be had, else EXACTLY today's legacy proof alone (`hybrid_member`,
 * `fingerprint` and `mldsa65_public_key` empty). NoIdentity (and SignFailed
 * when the legacy message itself cannot be built) are today's failures; a
 * missing sidecar or a failed ML-DSA signature is never a new one.
 */
inline Status sign_with_optional_proof(const std::function<std::string(const std::string&)>& build_legacy,
                                       Signed& out) {
    const Status s = sign_with_proof(build_legacy, out);
    if (s == Status::Ok || s == Status::NoIdentity) return s;
    out = Signed{};
    std::lock_guard<std::mutex> lock(machine_identity::mutex());
    dmp::CredentialFields c{};
    unsigned char seed[32];
    if (!machine_identity::load_usable(c, seed)) return Status::NoIdentity;
    struct Wipe { unsigned char* p; ~Wipe() { dmp::detail::secure_zero(p, 32); } } wipe{ seed };
    unsigned char pk[32];
    if (!dmp::detail::hex_to_bytes(c.public_key_hex, pk, 32)) return Status::NoIdentity;
    const std::string legacy = build_legacy ? build_legacy(c.public_key_hex) : std::string();
    if (legacy.empty()) return Status::SignFailed;
    unsigned char sig[64];
    dmp::detail::sign_detached(seed, pk, reinterpret_cast<const unsigned char*>(legacy.data()), legacy.size(), sig);
    out.public_key_hex = c.public_key_hex;
    out.legacy_message = legacy;
    out.legacy_signature = dmp::detail::to_hex(sig, sizeof(sig));
    log::client("machine identity: the ML-DSA key is unavailable; the request goes with its legacy proof only");
    return Status::Ok;
}

struct Rollover {
    std::string public_key_hex;      // the Ed25519 key (64 hex)
    std::string fingerprint;         // the ML-DSA key's
    std::string mldsa65_public_key;  // base64url
    std::string ed25519_signature;   // 128 hex
    std::string mldsa65_signature;   // base64url
};

/** The one-time QA rollover enrollment (spec I-5 (a), W4): both keys over
 *  virule-machine-rollover.h1|<API host>|<Ed25519 key>|<fingerprint>|<timestamp>|tester.
 *  This Client enrolls the `tester` role only (its tester bindings); the
 *  Desktop enrolls `issuer` (hybrid_proof.hpp kRolloverRole*). */
inline Status sign_rollover(const std::string& api_host, const std::string& timestamp, Rollover& out) {
    out = Rollover{};
    std::lock_guard<std::mutex> lock(machine_identity::mutex());
    dmp::CredentialFields c{};
    unsigned char seed[32];
    if (!machine_identity::load_usable(c, seed)) return Status::NoIdentity;
    struct Wipe { unsigned char* p; ~Wipe() { dmp::detail::secure_zero(p, 32); } } wipe{ seed };
    unsigned char pk[32];
    if (!dmp::detail::hex_to_bytes(c.public_key_hex, pk, 32)) return Status::NoIdentity;
    pqm::Identity pq;
    const Status s = detail::ensure_for(c, pq);
    if (s != Status::Ok) return s;
    pqc::HybridProof proof;
    if (!pqc::sign_both(pqc::rollover_message(api_host, c.public_key_hex, pq.fingerprint, timestamp,
                                              pqc::kRolloverRoleTester),
                        seed, pk, pq, proof)) {
        return Status::SignFailed;
    }
    out.public_key_hex = c.public_key_hex;
    out.fingerprint = pq.fingerprint;
    out.mldsa65_public_key = proof.mldsa65_public_key;
    out.ed25519_signature = proof.ed25519_signature;
    out.mldsa65_signature = proof.mldsa65_signature;
    return Status::Ok;
}

} // namespace vclient::machine_pq
