#pragma once
// Native QA invitation redemption: the tester machine's half of the
// browser/native handshake, ported from the VIRULE product's
// qa_access_service::redeem_invite. The wire contract is the published
// /v1/qa/redeem contract (VIRULE_BACKEND docs/API_CONTRACT_V1.md):
//
//   message  virule-qa-redeem.v2|<token>|<timestamp>
//   body     { token, timestamp, developer_public_key, developer_signature }
//
// The proof presents THIS machine's identity (machine_identity.hpp over
// dev_machine.cred); the service performs the authoritative issuer check,
// binding/re-binding and sibling invalidation, and answers one state:
//   verified | issuer | claimed | expired | invalid
// On `verified` the response carries the service-signed native tester
// credential, which the caller verifies (qa_credential::signature_valid)
// before writing qa_tester.cred.
//
// THE HYBRID REDEEM PROOF (post-quantum spec I-5a, W1; VIRULE_BACKEND
// src/v1/qa.ts redeemNative): the body also carries `hybrid_proof` by this
// machine's Ed25519 key AND its ML-DSA-65 sidecar key over
// `virule-dev-hybrid.h1|<fpr>|virule-qa-redeem.v2|<token>|<timestamp>`, which
// makes the binding HYBRID. The answer is still the v2 credential (the
// tester's older QA builds need it); the hybrid credential is asked for
// separately (client/qa_hybrid.hpp, POST /v1/qa/credential). When the
// sidecar cannot be had (DPAPI, disk) the redemption goes EXACTLY as today,
// with its legacy proof alone (functional preservation): the binding is then
// a legacy one. The one-time rollover converts only bindings that existed
// when this machine enrolled (VIRULE_BACKEND src/v1/qa.ts existedBy): a
// legacy binding made BEFORE the enrollment becomes hybrid once the sidecar
// works and the rollover is made; one made AFTER it stays legacy until the
// tester redeems a fresh invitation with a working sidecar. The QA TEST MODE's ephemeral identity stays legacy-only (it has no
// sidecar and never holds a credential the wrapper accepts on this machine).

#include <string>

#include "shared/client_state.hpp"
#include "shared/http_client.hpp"
#include "shared/json_scan.hpp"
#include "shared/logging.hpp"
#include "shared/machine_identity.hpp"
#include "shared/machine_pq.hpp"
#include "shared/protocol_reg.hpp"
#include "virule/core/launch_policy.hpp"
#include "virule/core/time.hpp"

namespace vclient::qa_service {

namespace lp = virule::core::launch_policy;

inline constexpr const wchar_t* kQaRedeemPathW = L"/v1/qa/redeem";

struct RedeemOutcome {
    std::string state;
    std::string organization_name;  // display label, may be empty
    std::string game_name;          // display label, may be empty
    // Filled when state == "verified":
    std::string organization_id;
    std::string tester_id;
    std::string machine_key;        // this machine's bound public key
    std::string bound_utc;          // the binding instant (service clock)
    std::string credential_signature; // service signature over the credential
};

// The redemption's proof for `message` (virule-qa-redeem.v2|token|timestamp):
// this machine's legacy proof plus the hybrid proof when its ML-DSA sidecar
// can be had, else EXACTLY today's legacy proof alone (hybrid_member empty;
// shared/machine_pq.hpp sign_with_optional_proof). false with today's copy
// only for today's failures (no identity, no signature).
inline bool redeem_proof(const std::string& message, std::string& public_key, std::string& signature,
                         std::string& hybrid_member, std::string& error_out) {
    public_key.clear();
    signature.clear();
    hybrid_member.clear();
    machine_pq::Signed s;
    const machine_pq::Status st = machine_pq::sign_with_optional_proof(
        [&](const std::string&) { return message; }, s);
    if (st == machine_pq::Status::NoIdentity || (st == machine_pq::Status::Ok && !lp::is_public_key_hex(s.public_key_hex))) {
        error_out = "This computer's VIRULE identity could not be created.";
        return false;
    }
    if (st != machine_pq::Status::Ok || !lp::is_signature_hex(s.legacy_signature)) {
        log::client(std::string("qa: the redemption proof could not be made (") + machine_pq::status_name(st) + ")");
        error_out = "This computer's VIRULE identity could not sign the request.";
        return false;
    }
    public_key = s.public_key_hex;
    signature = s.legacy_signature;
    hybrid_member = s.hybrid_member;
    return true;
}

// The /v1/qa/redeem body: today's four members, then `hybrid_proof` when one
// was made (W1). Without it the bytes are exactly today's.
inline std::string redeem_body(const std::string& token, const std::string& timestamp, const std::string& public_key,
                               const std::string& signature, const std::string& hybrid_member) {
    return std::string("{\"token\":\"") + token +
        "\",\"timestamp\":\"" + timestamp +
        "\",\"developer_public_key\":\"" + public_key +
        "\",\"developer_signature\":\"" + signature + "\"" +
        (hybrid_member.empty() ? std::string() : "," + hybrid_member) + "}";
}

// Redeem an invitation token AS THIS MACHINE. `test_identity` (Super Admin
// QA TEST MODE) presents an ephemeral throwaway key instead, so the
// authoring machine can exercise the full flow without the issuer answer
// and without touching its real identity. Returns false with plain product
// copy in error_out only for local/transport failures; service answers land
// in outcome.state.
inline bool redeem_invite(const std::string& token,
                          RedeemOutcome& outcome,
                          std::string& error_out,
                          bool test_identity = false) {
    namespace js = vclient::json_scan;
    outcome = RedeemOutcome{};
    error_out.clear();
    // 32-character Base64URL (current mint) or 64 lowercase hex (legacy).
    if (!protocol_reg::is_invite_token(token)) {
        outcome.state = "invalid";
        return true;
    }
    const std::string timestamp = virule::core::utc_timestamp_rfc3339();
    const std::string message = std::string("virule-qa-redeem.v2|") +
        token + "|" + timestamp;

    std::string public_key, signature, hybrid_member;
    if (test_identity) {
        if (!machine_identity::ephemeral_sign_hex(message, public_key, signature)) {
            error_out = "A QA test identity could not be created.";
            return false;
        }
    } else {
        bool created = false;
        (void)machine_identity::ensure(created);
        // Uninstall provenance: only an identity THIS product created may
        // ever be removed by a full VIRULE uninstall.
        if (created) state::mark_created_dev_machine_cred();
        // ONE load of the credential: the legacy proof and, when the sidecar
        // can be had, the hybrid proof, both by the same Ed25519 key.
        if (!redeem_proof(message, public_key, signature, hybrid_member, error_out)) return false;
    }

    const std::string body = redeem_body(token, timestamp, public_key, signature, hybrid_member);

    unsigned long status = 0;
    std::string response;
    if (!http::https_post_json(lp::kEmbargoApiHostW, kQaRedeemPathW, body, status, response)) {
        error_out = "QA verification couldn't be completed. Check your internet connection.";
        return false;
    }
    if (status != 200) {
        error_out = "QA verification couldn't be completed right now (status " +
            std::to_string(status) + ").";
        return false;
    }
    if (!js::find_string_in(response, 0, response.size(), "state", outcome.state) ||
        outcome.state.empty()) {
        error_out = "The QA verification answer couldn't be read.";
        return false;
    }
    (void)js::find_string_in(response, 0, response.size(), "organization_name", outcome.organization_name);
    (void)js::find_string_in(response, 0, response.size(), "game_name", outcome.game_name);
    if (outcome.state == "verified") {
        // The flat scanner finds the nested credential fields by key name;
        // every one of them is grammar-checked opaque hex / canonical UTC.
        if (!js::find_string_in(response, 0, response.size(), "organization_id", outcome.organization_id) ||
            !js::find_string_in(response, 0, response.size(), "tester_id", outcome.tester_id) ||
            !js::find_string_in(response, 0, response.size(), "machine_key", outcome.machine_key) ||
            !js::find_string_in(response, 0, response.size(), "bound_utc", outcome.bound_utc) ||
            !js::find_string_in(response, 0, response.size(), "credential_signature", outcome.credential_signature)) {
            error_out = "The QA credential couldn't be read.";
            return false;
        }
    }
    return true;
}

} // namespace vclient::qa_service
