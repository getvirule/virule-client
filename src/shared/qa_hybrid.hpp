#pragma once
// THE AUTOMATIC HYBRID QA PASS (owner answer 3, OWNER RULING 2026-12-03:
// "Automatic one-time rollover"; VIRULE/docs/specs/post-quantum-cryptography.md
// I-5 (a), I-5a, I-7, W1, W2, W4; VIRULE_BACKEND src/v1/qa.ts `rollover` and
// `hybridCredential`, docs/QA_ACCESS.md "Hybrid QA").
//
// Invisible: no screen, no setting, no copy. A tester's QA builds made by an
// updated VIRULE Desktop verify `virule-qa-tester.h1` credentials only, so
// this Client obtains one, on its own, for every QA tester credential it
// already holds for THIS machine:
//
//   1. THE ONE-TIME ROLLOVER (spec I-5 (a), W4). For the tester's EXISTING
//      bindings (made by a legacy redeem): this machine's Ed25519 key enrolls
//      its ML-DSA-65 sidecar key ONCE, signed by both keys, over
//        virule-machine-rollover.h1|<API host>|<Ed25519 key>|<fpr>|<timestamp>|tester
//      POST /v1/qa/rollover {public_key, mldsa65_public_key, timestamp,
//      ed25519_signature, mldsa65_signature, role: "tester"} (the ROLE: this
//      Client never enrolls `issuer`, the Desktop's). 200 {enrolled:true, mldsa_fpr}
//      settles it (the service answers the same again, idempotently); 409
//      different_key_enrolled (the first enrollment is permanent, and this
//      sidecar is not the enrolled key) and 403 rollover_closed (the owner
//      closed the window) are final and silent. Anything else waits on a
//      ladder. Sent only while a legacy credential bound to this machine
//      exists: a machine with none has nothing to roll over.
//   2. THE HYBRID CREDENTIAL (I-5a, W1, W2). For each such credential with no
//      hybrid counterpart for the same relationship, machine key, fingerprint
//      and binding instant: POST /v1/qa/credential {organization_id,
//      tester_id, developer_public_key, timestamp, developer_signature,
//      hybrid_proof} with the legacy trio over
//        virule-qa-credential.v1|<org>|<tester>|<timestamp>
//      and the hybrid proof over it. The service answers the h1 credential
//      only when the relationship AND the binding are hybrid; a refusal means
//      "not hybrid yet" (the developer's Desktop has not rolled over, or the
//      binding is legacy): the v2 credential stays, and the next pass asks
//      again. A credential is stored (qa_credential::save_h1) only after it
//      verifies under VIRULE's `qa` key and names THIS machine's two keys.
//
// WHEN: at startup and on the scheduled check's cadence, and right after a
// redemption (client/qa_flow.hpp). A sandboxed run (LOCALAPPDATA redirected)
// makes only the credential step, and only right after its own redemption
// (which already presented this machine to the service): never the
// unprompted pass, never the rollover. The QA TEST MODE store is never
// touched.
//
// THE RECORD (client\qa_rollover[.staging].json; no secret): the Ed25519 key
// and fingerprint the enrollment was for, its outcome, and the ladder. A
// record for another key or fingerprint (a replaced credential or sidecar)
// is replaced by the next attempt.
//
// Pure apart from the record file: the signing, the sending, the stores and
// the verification are injected (Deps), so the whole exchange is tested with
// fakes and no network (tests/qa_hybrid).

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <string>
#include <system_error>
#include <vector>

#include "shared/json_scan.hpp"
#include "shared/qa_credential.hpp"
#include "virule/core/pqc/hybrid_proof.hpp"

namespace vclient::qa_hybrid {

inline constexpr const char* kRolloverRoute = "/v1/qa/rollover";
inline constexpr const char* kCredentialRoute = "/v1/qa/credential";
inline constexpr const char* kCredentialPrefix = "virule-qa-credential.v1";
// The retry ladder (seconds; the last step repeats). The pass itself runs at
// most at startup, every six hours and after a redemption.
inline constexpr std::int64_t kLadder[] = { 60, 600, 3600, 21600 };
inline constexpr std::int64_t kLadderCap = 21600;

inline bool is_hex(const std::string& s, size_t n) {
    if (s.size() != n) return false;
    for (const char c : s) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    return true;
}

inline std::int64_t backoff_seconds(std::int64_t failures) {
    const std::int64_t steps = (std::int64_t)(sizeof(kLadder) / sizeof(kLadder[0]));
    if (failures <= 0) return kLadder[0];
    return kLadder[std::min<std::int64_t>(failures - 1, steps - 1)];
}

// ------------------------------------------------------------- the wire --

struct RolloverProof {
    std::string public_key;          // Ed25519, 64 hex
    std::string fingerprint;         // ML-DSA-65, 64 hex
    std::string mldsa65_public_key;  // base64url
    std::string ed25519_signature;   // 128 hex
    std::string mldsa65_signature;   // base64url
};

// THE ROLE (spec I-5, W4): this Client enrolls `tester` only (signed as the
// message's last field by machine_pq::sign_rollover, and sent as `role`); the
// service records each role separately, so a tester enrollment never
// converts the developer's issuer pins.
inline constexpr const char* kRolloverRole = virule::core::pqc::kRolloverRoleTester;

inline std::string rollover_body(const RolloverProof& p, const std::string& timestamp) {
    return "{\"public_key\":\"" + p.public_key + "\",\"mldsa65_public_key\":\"" + p.mldsa65_public_key +
           "\",\"timestamp\":\"" + timestamp + "\",\"ed25519_signature\":\"" + p.ed25519_signature +
           "\",\"mldsa65_signature\":\"" + p.mldsa65_signature + "\",\"role\":\"" + kRolloverRole + "\"}";
}

inline std::string credential_message(const std::string& org, const std::string& tester, const std::string& ts) {
    return std::string(kCredentialPrefix) + "|" + org + "|" + tester + "|" + ts;
}

inline std::string credential_body(const std::string& org, const std::string& tester, const std::string& public_key,
                                   const std::string& ts, const std::string& signature,
                                   const std::string& hybrid_member) {
    return "{\"organization_id\":\"" + org + "\",\"tester_id\":\"" + tester + "\",\"developer_public_key\":\"" +
           public_key + "\",\"timestamp\":\"" + ts + "\",\"developer_signature\":\"" + signature + "\"," +
           hybrid_member + "}";
}

/** Read a /v1/qa/credential answer into a hybrid store entry, accepting it
 *  only when it is the h1 form for the relationship asked about and names
 *  THIS machine's Ed25519 key and ML-DSA fingerprint. Verification of the
 *  service signature is the caller's next step. */
inline bool read_credential_answer(const std::string& body, const std::string& org, const std::string& tester,
                                   const std::string& my_key, const std::string& my_fpr,
                                   qa_credential::Entry& out) {
    namespace js = json_scan;
    out = qa_credential::Entry{};
    std::string state, form;
    if (!js::find_string_in(body, 0, body.size(), "state", state) || state != "verified") return false;
    if (!js::find_string_in(body, 0, body.size(), "doc_form", form) || form != "h1") return false;
    if (!js::find_string_in(body, 0, body.size(), "organization_id", out.organization_id) ||
        !js::find_string_in(body, 0, body.size(), "tester_id", out.tester_id) ||
        !js::find_string_in(body, 0, body.size(), "machine_key", out.machine_key) ||
        !js::find_string_in(body, 0, body.size(), "machine_mldsa_fpr", out.machine_mldsa_fpr) ||
        !js::find_string_in(body, 0, body.size(), "bound_utc", out.bound_utc) ||
        !js::find_string_in(body, 0, body.size(), "credential_signature", out.signature)) {
        return false;
    }
    (void)js::find_string_in(body, 0, body.size(), "organization_name", out.organization_name);
    return out.organization_id == org && out.tester_id == tester && out.machine_key == my_key &&
           out.machine_mldsa_fpr == my_fpr && qa_credential::is_hybrid(out);
}

// --------------------------------------------------------------- the record --

// PER ROLE: the record carries `"role":"tester"` and a record without it
// (written before the role existed) reads as nothing, so the enrollment is
// made again with its role.
struct Record {
    std::string role;          // "tester" (kRolloverRole)
    std::string ed25519;       // the key the enrollment was for
    std::string mldsa_fpr;     // and its sidecar fingerprint
    std::string outcome;       // "enrolled" | "different_key" | "closed" | "" (unsettled)
    std::int64_t failures = 0;
    std::int64_t next_attempt = 0; // epoch seconds
    std::int64_t updated = 0;
};

inline Record parse(const std::string& t) {
    Record r;
    long long n = 0;
    (void)json_scan::find_string_in(t, 0, t.size(), "role", r.role);
    if (r.role != kRolloverRole) return Record{};
    (void)json_scan::find_string_in(t, 0, t.size(), "ed25519", r.ed25519);
    (void)json_scan::find_string_in(t, 0, t.size(), "mldsa_fpr", r.mldsa_fpr);
    (void)json_scan::find_string_in(t, 0, t.size(), "outcome", r.outcome);
    if (json_scan::find_number_in(t, 0, t.size(), "failures", n)) r.failures = n;
    if (json_scan::find_number_in(t, 0, t.size(), "next_attempt", n)) r.next_attempt = n;
    if (json_scan::find_number_in(t, 0, t.size(), "updated", n)) r.updated = n;
    if (!is_hex(r.ed25519, 64) || !is_hex(r.mldsa_fpr, 64) ||
        !(r.outcome.empty() || r.outcome == "enrolled" || r.outcome == "different_key" || r.outcome == "closed")) {
        return Record{};
    }
    return r;
}

inline std::string serialize(const Record& r) {
    return "{\"version\":1,\"role\":\"" + std::string(kRolloverRole) + "\",\"ed25519\":\"" + r.ed25519 +
           "\",\"mldsa_fpr\":\"" + r.mldsa_fpr + "\",\"outcome\":\"" +
           r.outcome + "\",\"failures\":" + std::to_string(r.failures) + ",\"next_attempt\":" +
           std::to_string(r.next_attempt) + ",\"updated\":" + std::to_string(r.updated) + "}";
}

inline Record load(const std::filesystem::path& f) {
    if (f.empty()) return {};
    std::ifstream in(f, std::ios::binary);
    if (!in) return {};
    return parse(std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>()));
}

inline bool save(const std::filesystem::path& f, const Record& r) {
    if (f.empty()) return false;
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

enum class Step { send, enrolled, refused, waiting };

inline const char* step_name(Step s) {
    switch (s) {
    case Step::send: return "send";
    case Step::enrolled: return "enrolled";
    case Step::refused: return "refused";
    case Step::waiting: return "waiting";
    }
    return "?";
}

inline Step decide_rollover(const Record& r, const std::string& key, const std::string& fpr, std::int64_t now) {
    if (r.ed25519 != key || r.mldsa_fpr != fpr) return Step::send;
    if (r.outcome == "enrolled") return Step::enrolled;
    if (r.outcome == "different_key" || r.outcome == "closed") return Step::refused;
    // A clock moved back far past the ladder's cap does not strand it.
    if (r.next_attempt > now && r.next_attempt - now <= kLadderCap) return Step::waiting;
    return Step::send;
}

inline void apply_rollover(Record& r, const std::string& key, const std::string& fpr, unsigned long status,
                           const std::string& body, std::int64_t now) {
    if (r.ed25519 != key || r.mldsa_fpr != fpr) r = Record{};
    r.role = kRolloverRole;
    r.ed25519 = key;
    r.mldsa_fpr = fpr;
    r.updated = now;
    std::string answered;
    if (status == 200 && body.find("\"enrolled\":true") != std::string::npos &&
        json_scan::find_string_in(body, 0, body.size(), "mldsa_fpr", answered) && answered == fpr) {
        r.outcome = "enrolled";
    } else if (status == 409 && body.find("\"different_key_enrolled\"") != std::string::npos) {
        r.outcome = "different_key";
    } else if (status == 403 && body.find("\"rollover_closed\"") != std::string::npos) {
        r.outcome = "closed";
    } else {
        r.outcome.clear();
        r.failures += 1;
        r.next_attempt = now + backoff_seconds(r.failures);
        return;
    }
    r.failures = 0;
    r.next_attempt = 0;
}

// ------------------------------------------------- what still wants a credential --

/** The legacy credentials bound to THIS machine whose hybrid counterpart
 *  (same relationship, machine key, fingerprint and binding instant) is not
 *  held yet. */
inline std::vector<qa_credential::Entry> wanted(const std::vector<qa_credential::Entry>& legacy,
                                                const std::vector<qa_credential::Entry>& hybrid,
                                                const std::string& my_key, const std::string& my_fpr) {
    std::vector<qa_credential::Entry> out;
    for (const auto& e : legacy) {
        if (e.machine_key != my_key || !is_hex(e.organization_id, 32) || !is_hex(e.tester_id, 32) ||
            !is_hex(e.signature, 128)) {
            continue;
        }
        bool held = false;
        for (const auto& h : hybrid) {
            if (h.organization_id == e.organization_id && h.tester_id == e.tester_id && h.machine_key == my_key &&
                h.machine_mldsa_fpr == my_fpr && h.bound_utc == e.bound_utc) {
                held = true;
                break;
            }
        }
        bool dup = false;
        for (const auto& o : out) dup = dup || (o.organization_id == e.organization_id && o.tester_id == e.tester_id);
        if (!held && !dup) out.push_back(e);
    }
    return out;
}

// ---------------------------------------------------------------- one pass --

struct Reply {
    unsigned long status = 0; // 0 = no HTTP answer
    std::string body;
};

struct HybridSigned {
    std::string public_key;  // the Ed25519 key both signatures are by
    std::string signature;   // the legacy signature, 128 hex
    std::string member;      // "\"hybrid_proof\":{...}"
};

struct Deps {
    // false: the hybrid credential step only (a sandboxed run right after
    // its own redemption: the rollover is never made for a throwaway key).
    bool rollover = true;
    std::filesystem::path record_file;
    std::function<std::string()> machine_key;   // "" = no usable credential (never creates one)
    std::function<std::string()> fingerprint;   // the sidecar's (ensured); "" = unavailable
    std::function<bool(const std::string& timestamp, RolloverProof& out)> sign_rollover;
    std::function<bool(const std::string& legacy_message, HybridSigned& out)> sign_hybrid;
    std::function<Reply(const char* route, const std::string& body)> post;
    std::function<std::vector<qa_credential::Entry>()> legacy;  // the legacy store
    std::function<std::vector<qa_credential::Entry>()> hybrid;  // the hybrid store
    std::function<bool(const qa_credential::Entry&)> verify_h1; // VIRULE's `qa` key
    std::function<bool(const qa_credential::Entry&)> store_h1;
    std::function<std::string()> timestamp;     // canonical UTC
    std::int64_t now = 0;
    std::function<void(const std::string&)> log;
};

struct Result {
    bool ran = false;          // a legacy credential of this machine exists and the sidecar is there
    Step rollover = Step::waiting;
    int asked = 0;             // credential requests made
    int stored = 0;            // hybrid credentials verified and written
};

inline Result run(Deps& d) {
    Result res;
    auto log = [&](const std::string& t) { if (d.log) d.log(t); };
    const std::string key = d.machine_key ? d.machine_key() : std::string();
    if (!is_hex(key, 64)) return res;
    const std::vector<qa_credential::Entry> legacy = d.legacy ? d.legacy() : std::vector<qa_credential::Entry>{};
    bool mine = false;
    for (const auto& e : legacy) mine = mine || (e.machine_key == key && is_hex(e.signature, 128));
    if (!mine) return res;
    const std::string fpr = d.fingerprint ? d.fingerprint() : std::string();
    if (!is_hex(fpr, 64)) {
        log("qa: hybrid pass waits: this computer's ML-DSA key is unavailable");
        return res;
    }
    res.ran = true;

    // 1. The one-time rollover.
    Record r = load(d.record_file);
    res.rollover = decide_rollover(r, key, fpr, d.now);
    if (res.rollover == Step::send && d.rollover) {
        const std::string ts = d.timestamp ? d.timestamp() : std::string();
        RolloverProof p;
        if (d.sign_rollover && d.sign_rollover(ts, p) && p.public_key == key && p.fingerprint == fpr) {
            const Reply reply = d.post ? d.post(kRolloverRoute, rollover_body(p, ts)) : Reply{};
            apply_rollover(r, key, fpr, reply.status, reply.body, d.now);
            if (!save(d.record_file, r)) log("qa: the rollover record could not be written");
            log("qa: one-time rollover: " + (r.outcome.empty() ? "retry later (" + std::to_string(reply.status) + ")"
                                                               : r.outcome));
            res.rollover = decide_rollover(r, key, fpr, d.now);
        } else {
            log("qa: one-time rollover waits: the enrollment could not be signed");
        }
    }

    // 2. The hybrid credential of each relationship that lacks one.
    const std::vector<qa_credential::Entry> h1 = d.hybrid ? d.hybrid() : std::vector<qa_credential::Entry>{};
    for (const auto& e : wanted(legacy, h1, key, fpr)) {
        const std::string ts = d.timestamp ? d.timestamp() : std::string();
        HybridSigned s;
        if (!d.sign_hybrid || !d.sign_hybrid(credential_message(e.organization_id, e.tester_id, ts), s) ||
            s.public_key != key || !is_hex(s.signature, 128) || s.member.empty()) {
            log("qa: the hybrid credential request could not be signed");
            break;
        }
        ++res.asked;
        const Reply reply = d.post ? d.post(kCredentialRoute,
            credential_body(e.organization_id, e.tester_id, s.public_key, ts, s.signature, s.member)) : Reply{};
        if (reply.status != 200) continue; // not hybrid (yet), or unreachable: asked again next pass
        qa_credential::Entry got;
        if (!read_credential_answer(reply.body, e.organization_id, e.tester_id, key, fpr, got)) {
            log("qa: a hybrid credential answer could not be read; nothing written");
            continue;
        }
        if (got.organization_name.empty()) got.organization_name = e.organization_name;
        if (!d.verify_h1 || !d.verify_h1(got)) {
            log("qa: a hybrid credential did not verify; nothing written");
            continue;
        }
        if (d.store_h1 && d.store_h1(got)) {
            ++res.stored;
            log("qa: hybrid credential written");
        } else {
            log("qa: hybrid credential write failed");
        }
    }
    return res;
}

} // namespace vclient::qa_hybrid
