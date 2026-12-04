#pragma once
// The QA verification flow, as the VIRULE Client runs it. This is the
// Admin's run_qa_verify_mode ported onto the client: validate the token,
// redeem AS THIS MACHINE against /v1/qa/redeem, verify the service's
// signature over the returned credential, write qa_tester.cred, and hand
// the outcome to whoever owns the visible UX.
//
// BROWSER/NATIVE OWNERSHIP (the locked owner rule): while an invitation
// page is open the browser owns ALL visible verification UX and this runs
// silently. The final state is pushed to any page connected to this
// client's own bridge; if none is there, a running VIRULE Admin GUI
// session's bridge (port 47611) is asked to deliver it to its pages. Only
// when no page anywhere was open does the native result card appear.
//
// SUPER ADMIN QA TEST MODE (the Admin's machine-local flag file) is
// honored identically here: redeem with an ephemeral throwaway identity
// and write the isolated qa_tester_test.cred, so the authoring machine
// can exercise the client end to end without touching its real identity
// or the real credential store.
//
// THE HYBRID QA PASS (owner answer 3, OWNER RULING 2026-12-03; post-quantum
// spec I-5 (a), I-5a; shared/qa_hybrid.hpp): after a redemption, at startup
// and on the scheduled cadence, this Client enrolls its ML-DSA-65 sidecar key
// once for its existing tester bindings and obtains the hybrid credential of
// every relationship the service has made hybrid. Silent: the redemption's
// outcome, copy and timing are unchanged (the pass runs on its own thread).

#include <atomic>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

#include "client/bridge.hpp"
#include "client/result_card.hpp"
#include "shared/environment.hpp"
#include "shared/http_client.hpp"
#include "shared/lifecycle_intent.hpp"
#include "shared/logging.hpp"
#include "shared/machine_identity.hpp"
#include "shared/machine_pq.hpp"
#include "shared/paths.hpp"
#include "shared/qa_credential.hpp"
#include "shared/qa_hybrid.hpp"
#include "shared/qa_service.hpp"
#include "virule/core/launch_policy.hpp"
#include "virule/core/time.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace vclient::qa_flow {

// A duplicate ACCEPT for the same token inside a short window (a double
// click, a page retry, bridge + protocol racing) must not redeem twice.
inline bool debounce(const std::string& token) {
    static std::mutex mutex;
    static std::string last_token;
    static ULONGLONG last_tick = 0;
    std::lock_guard<std::mutex> lock(mutex);
    const ULONGLONG now = GetTickCount64();
    if (token == last_token && now - last_tick < 10000) return false;
    last_token = token;
    last_tick = now;
    return true;
}

inline bool qa_test_mode_enabled() {
    std::error_code ec;
    return std::filesystem::exists(paths::qa_test_mode_flag(), ec);
}

struct Outcome {
    bool success = false;
    std::string wire_state = "error"; // pushed to pages
    std::string primary;              // native card copy
    std::string secondary;
};

// The last redemption outcome, by token. Exists for the Setup takeover's
// "Finishing up…" continuation card: when the page and the takeover race
// the same ACCEPT, the debounce lets exactly one flow redeem, and the
// other side (holding the visible card) adopts the recorded outcome
// instead of redeeming twice or stranding the card.
inline std::mutex g_last_mutex;
inline std::string g_last_token;
inline Outcome g_last_outcome;
inline bool g_last_valid = false;

inline void record_outcome(const std::string& token, const Outcome& out) {
    std::lock_guard<std::mutex> lock(g_last_mutex);
    g_last_token = token;
    g_last_outcome = out;
    g_last_valid = true;
}

inline bool try_last_outcome(const std::string& token, Outcome& out) {
    std::lock_guard<std::mutex> lock(g_last_mutex);
    if (!g_last_valid || g_last_token != token) return false;
    out = g_last_outcome;
    return true;
}

// ---- the hybrid QA pass (shared/qa_hybrid.hpp) ----

inline std::filesystem::path hybrid_record_file() {
    const auto d = paths::client_state_dir();
    if (d.empty()) return d;
    return d / (env::kStaging ? L"qa_rollover.staging.json" : L"qa_rollover.json");
}

// One pass at a time; a second caller waits for the first, then runs (its
// stores are re-read, so it asks only for what is still missing).
inline std::mutex& hybrid_pass_mutex() {
    static std::mutex m;
    return m;
}

// A SANDBOXED CLIENT (LOCALAPPDATA redirected = a test harness or the
// sandboxed real-Desktop run) NEVER ENROLLS and never makes the unprompted
// pass: the check-in's and custody's rule. PROMPTED (right after its OWN
// redemption, which already presented this machine to the service, or when a
// QA build's wrapper asks at first need, hybrid_refresh_now) it asks for the
// hybrid credential (the service writes nothing for that request), so a
// sandboxed QA journey reaches the hybrid store too.
inline void hybrid_pass(bool prompted = false) {
    const bool sandboxed = paths::environment_redirected();
    if (sandboxed && !prompted) return;
    // An uninstall wins: nothing is written under it.
    if (bridge::g_uninstalling.load() || lifecycle::uninstall_intent_active()) return;
    std::lock_guard<std::mutex> lock(hybrid_pass_mutex());
    namespace lp = virule::core::launch_policy;
    namespace qh = qa_hybrid;
    std::string host;
    for (const wchar_t* p = lp::kEmbargoApiHostW; *p; ++p) host += (char)*p;
    qh::Deps d;
    d.rollover = !sandboxed;
    d.record_file = hybrid_record_file();
    d.machine_key = [] { return machine_identity::public_key_hex(); };
    d.fingerprint = [] {
        std::string fpr;
        return machine_pq::ensure_sidecar(&fpr) == machine_pq::Status::Ok ? fpr : std::string();
    };
    d.sign_rollover = [host](const std::string& ts, qh::RolloverProof& out) {
        machine_pq::Rollover r;
        if (machine_pq::sign_rollover(host, ts, r) != machine_pq::Status::Ok) return false;
        out.public_key = r.public_key_hex;
        out.fingerprint = r.fingerprint;
        out.mldsa65_public_key = r.mldsa65_public_key;
        out.ed25519_signature = r.ed25519_signature;
        out.mldsa65_signature = r.mldsa65_signature;
        return true;
    };
    d.sign_hybrid = [](const std::string& message, qh::HybridSigned& out) {
        machine_pq::Signed s;
        if (machine_pq::sign_with_proof([&](const std::string&) { return message; }, s) != machine_pq::Status::Ok) {
            return false;
        }
        out.public_key = s.public_key_hex;
        out.signature = s.legacy_signature;
        out.member = s.hybrid_member;
        return true;
    };
    d.post = [](const char* route, const std::string& body) {
        qh::Reply r;
        std::wstring path;
        for (const char* p = route; *p; ++p) path += (wchar_t)*p;
        (void)http::https_post_json(lp::kEmbargoApiHostW, path.c_str(), body, r.status, r.body);
        return r;
    };
    d.legacy = [] { return qa_credential::load(paths::security_dir()); };
    d.hybrid = [] { return qa_credential::load_h1(paths::security_dir()); };
    d.verify_h1 = [](const qa_credential::Entry& e) { return qa_credential::h1_signature_valid(e); };
    d.store_h1 = [](const qa_credential::Entry& e) { return qa_credential::save_h1(paths::security_dir(), e); };
    d.timestamp = [] { return virule::core::utc_timestamp_rfc3339(); };
    d.now = (std::int64_t)time(nullptr);
    d.log = [](const std::string& t) { log::client(t); };
    (void)qh::run(d);
}

inline void hybrid_pass_async(bool prompted = false) {
    std::thread([prompted] { hybrid_pass(prompted); }).detach();
}

// THE HYBRID CREDENTIAL AT FIRST NEED (the orchestrator's M3, 2026-12-03):
// a QA build from an updated Desktop reads only qa_tester_h1.cred, so an
// existing tester whose relationship has just become hybrid would see no QA
// panel until the next scheduled pass (up to six hours). The build's wrapper,
// finding no hybrid credential held here but a legacy one, asks this Client
// once over the local bridge ({"type":"qa_hybrid_refresh"}, LOCAL ONLY; v2_mvp
// wrapper_runtime local_client_bridge qa_hybrid_refresh) and reads the store
// again. The pass runs NOW (the one-time rollover and the hybrid credential
// requests), bounded: the answer goes after it ends or after `bound_ms`,
// whichever is first (the pass itself keeps running and its credential is
// there for the next launch). At most one prompted pass a minute, so a build
// launched again and again repeats no network round trip. No UI.
inline std::atomic<unsigned long long>& hybrid_refresh_tick() {
    static std::atomic<unsigned long long> t{ 0 };
    return t;
}

inline std::string hybrid_refresh_now(unsigned long long bound_ms = 6000) {
    const unsigned long long now = GetTickCount64();
    const unsigned long long last = hybrid_refresh_tick().load();
    if (last != 0 && now - last < 60000) {
        return "{\"type\":\"qa_hybrid_refresh\",\"done\":false,\"recent\":true}";
    }
    hybrid_refresh_tick().store(now);
    const auto done = std::make_shared<std::atomic<bool>>(false);
    std::thread([done] {
        hybrid_pass(/*prompted=*/true);
        done->store(true);
    }).detach();
    while (!done->load() && GetTickCount64() - now < bound_ms) Sleep(50);
    const bool finished = done->load();
    log::client(std::string("qa: hybrid pass at first need ") + (finished ? "done" : "still running at the bound"));
    return std::string("{\"type\":\"qa_hybrid_refresh\",\"done\":") + (finished ? "true" : "false") + "}";
}

// Redeem and write. Pure worker: no UI, no sockets.
inline Outcome redeem_and_store(const std::string& token) {
    Outcome out;
    const bool test_mode = qa_test_mode_enabled();

    qa_service::RedeemOutcome outcome;
    std::string error;
    if (!qa_service::redeem_invite(token, outcome, error, test_mode)) {
        out.primary = "Something went wrong.";
        out.secondary = error.empty() ? "Try again." : error;
        out.wire_state = "error";
        log::client("qa: redemption failed: " + (error.empty() ? "unknown" : error));
        return out;
    }
    if (outcome.state == "verified") {
        qa_credential::Entry entry;
        entry.organization_id = outcome.organization_id;
        entry.tester_id = outcome.tester_id;
        entry.machine_key = outcome.machine_key;
        entry.bound_utc = outcome.bound_utc;
        entry.signature = outcome.credential_signature;
        entry.organization_name = outcome.organization_name;
        // Verify before writing: the credential must carry the VIRULE
        // service's signature (the wrapper re-checks this at launch, so a
        // credential failing here could never work anyway).
        if (!qa_credential::signature_valid(entry)) {
            out.primary = "Something went wrong.";
            out.secondary = "Try again.";
            out.wire_state = "error";
            log::client("qa: credential signature did not verify; nothing written");
            return out;
        }
        if (qa_credential::save(paths::security_dir(), entry,
                                test_mode ? qa_credential::kTestFileName
                                          : qa_credential::kFileName)) {
            out.success = true;
            out.primary = "You're all set.";
            out.wire_state = "verified";
            log::client(std::string("qa: credential written (") +
                        (test_mode ? "test mode" : "production") + ")");
            // The relationship's hybrid credential, when the service has made
            // it hybrid (shared/qa_hybrid.hpp), on its own thread.
            if (!test_mode) hybrid_pass_async(/*prompted=*/true);
        } else {
            out.primary = "Something went wrong.";
            out.secondary = "Try again.";
            out.wire_state = "error";
            log::client("qa: credential write failed");
        }
    } else if (outcome.state == "issuer") {
        out.primary = "This invite is for your QA tester.";
        out.secondary = "To test the QA panel yourself, turn on Developer Mode in this game's QA tool.";
        out.wire_state = "issuer";
    } else if (outcome.state == "claimed") {
        out.primary = "This invite is no longer active.";
        out.secondary = "Ask your contact for a new invite.";
        out.wire_state = "claimed";
    } else if (outcome.state == "expired") {
        out.primary = "This invite has expired.";
        out.secondary = "Ask your contact for a new invite.";
        out.wire_state = "expired";
    } else {
        out.primary = "This invite is no longer active.";
        out.secondary = "Ask your contact for a new invite.";
        out.wire_state = "invalid";
    }
    return out;
}

// Ask a running VIRULE Admin GUI session (its qa_bridge on 47611) to
// deliver the result to its pages. Returns whether a page was open there.
inline bool report_via_admin_bridge(const std::string& token, const std::string& state) {
    std::string response;
    const std::string request = "{\"type\":\"qa_result\",\"token\":\"" + token +
        "\",\"state\":\"" + state + "\"}";
    if (!bridge::loopback_roundtrip(47611, nullptr, "\"virule\"", request, response)) {
        return false;
    }
    if (response.find("\"qa_page_state\"") == std::string::npos) return false;
    return response.find("\"open\":true") != std::string::npos;
}

// The whole flow for one accepted token, including the ownership decision.
// `wait_grace_ms` gives a just-launched browser handoff a moment to
// (re)connect to this client's bridge before deciding no page is watching.
inline void run(const std::string& token, unsigned wait_grace_ms = 3000) {
    // Stamp QA activity BEFORE the debounce: even a duplicate ACCEPT proves
    // a browser page is driving the flow natively (what Setup's handoff
    // decision reads via status qa_last_s).
    bridge::touch_qa_activity();
    if (!debounce(token)) return;
    const Outcome out = redeem_and_store(token);
    record_outcome(token, out);

    bool page_open = false;
    const ULONGLONG deadline = GetTickCount64() + wait_grace_ms;
    for (;;) {
        if (bridge::any_page_open()) {
            page_open = bridge::broadcast_qa_result(token, out.wire_state);
            if (page_open) break;
        }
        if (GetTickCount64() >= deadline) break;
        Sleep(150);
    }
    // The Setup takeover's lifecycle continuation card ("Finishing up…")
    // is already on screen: the outcome lands THERE (lifecycle continuity),
    // and the page push above still reached any open page simultaneously.
    if (result_card::is_working_visible()) {
        result_card::update(out.primary,
                            out.success ? std::string() : out.secondary);
        return;
    }
    if (!page_open) {
        page_open = report_via_admin_bridge(token, out.wire_state);
    }
    if (!page_open) {
        result_card::show(out.primary, out.success ? std::string() : out.secondary);
        result_card::wait_closed();
    }
}

} // namespace vclient::qa_flow
