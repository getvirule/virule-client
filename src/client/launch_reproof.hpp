// THE SERVICE'S WORD BEFORE EVERY PLAY, WITH THE A2 RE-PROOF
// (owner brief 2026-12-11, A2, verbatim: "Signing out or revoking a device
// must prevent further evaluation launches under that installation's ended
// authorization. Signing in and establishing valid authorization again
// restores normal access where otherwise permitted. Do not cancel
// assignments, erase evidence or invalidate unrelated machine credentials.")
//
// The service (VIRULE_BACKEND migration 0046, `evaluator_credentials.
// proof_device_id`; docs/EVALUATIONS.md "the machine bound") answers the
// wrapper's launch check `not_authorized` unless the desktop authorization
// that last PROVED this computer's evaluator binding is still live. Signing
// out revokes it; signing in again creates a new one, which counts only
// once the binding is proved under it. So, signed in, every Play first
// proves the binding again (POST /v1/assignments/credential with this
// computer's proof of possession; the service answers the held credential
// unchanged and records this sign-in as the proving one), and the hybrid
// binding too where this computer holds a hybrid credential, BEFORE the
// ticket is asked. Nothing is cancelled, erased or re-issued here.
//
// Signed out with an evaluator credential held, Play is refused at once
// with the code `signed_out` (the launcher says the Desktop's existing
// signed-out sentence), instead of starting a wrapper whose online check
// refuses. Signed out with NO evaluator credential (a staging development
// simulation) is unchanged: the wrapper decides.
//
// Pure: main.cpp `prelaunch_service_check` supplies the operations;
// tests/launch_reproof covers every path with fakes.
#pragma once

#include <functional>
#include <string>

namespace vclient::launch_reproof {

// One service answer: HTTP status (0 = no answer), the error code and the
// service's sentence when it refused.
struct Answer {
    int status = 0;
    std::string code, message;
};

struct Ops {
    std::function<bool()> signed_in;
    std::function<bool()> credential_held;          // evaluator.cred
    std::function<bool()> hybrid_credential_held;   // evaluator_h1.cred
    // The proofs: status 200/201 = proved. An EMPTY function = this
    // computer cannot make that proof now (no identity / no device id /
    // no ML-DSA key): the step is skipped with a log line.
    std::function<Answer()> prove;
    std::function<Answer()> prove_hybrid;
    std::function<Answer()> ticket;
    std::function<void(const std::string&)> log;
    // THE ONE BUDGET (the Admin host waits 30 s for `game_launch`, which
    // also walks the game folder after this): false = the time for the
    // service's word is spent, so the next step is not started and the
    // answer is "no answer" (offline). Empty = unbounded (tests).
    std::function<bool()> time_left;
};

// Status kNoAuthorization: no DPoP authorization could be made for the
// request (the session refresh was refused and the installation signed out,
// or the session's key could not be read). It is never "offline".
inline constexpr int kNoAuthorization = -2;

// The word handed to the launcher (launcher.hpp Config::ServiceWord's
// meaning): status -1 = not asked (the wrapper decides), with code
// "signed_out" = refuse with the signed-out sentence; 0 = no answer.
inline Answer word(const Ops& ops) {
    Answer w;
    const auto say = [&](const std::string& t) { if (ops.log) ops.log(t); };
    if (!ops.signed_in || !ops.signed_in()) {
        w.status = -1;
        if (ops.credential_held && ops.credential_held()) w.code = "signed_out";
        return w;
    }
    const auto proved = [](const Answer& a) { return a.status == 200 || a.status == 201; };
    const auto out_of_time = [&] { return ops.time_left && !ops.time_left(); };
    // No authorization could be made: if that signed this installation out
    // (the service refused the session refresh: a revoked device), the
    // signed-out word; otherwise not asked, the wrapper decides (the ticket's
    // meaning of the same condition before A2).
    const auto no_auth_word = [&]() -> Answer {
        Answer r;
        r.status = -1;
        if (!ops.signed_in() && ops.credential_held && ops.credential_held()) r.code = "signed_out";
        say(r.code.empty() ? "launch: no authorization could be made for the service's word; the wrapper decides"
                           : "launch: this installation was signed out while asking; refused as signed out");
        return r;
    };
    // No evaluator credential here yet: nothing to prove again (the Desktop's
    // pre-check asks "verify", which makes the whole chain under this sign-in).
    const bool held = ops.credential_held && ops.credential_held();
    if (!held) {
        // fall through to the ticket
    } else if (ops.prove) {
        if (out_of_time()) { w.status = 0; return w; }
        const Answer p = ops.prove();
        if (p.status == kNoAuthorization) return no_auth_word();
        if (p.status == 0) { say("launch: the evaluator binding could not be proved (no answer)"); w.status = 0; return w; }
        if (!proved(p)) {
            say("launch: the evaluator binding was not proved (" + std::to_string(p.status) + " " + p.code + ")");
        } else if (ops.hybrid_credential_held && ops.hybrid_credential_held()) {
            if (!ops.prove_hybrid) {
                say("launch: the hybrid evaluator binding waits (this computer's ML-DSA key is unavailable)");
            } else {
                if (out_of_time()) { w.status = 0; return w; }
                const Answer h = ops.prove_hybrid();
                if (h.status == kNoAuthorization) return no_auth_word();
                if (h.status == 0) { say("launch: the hybrid evaluator binding could not be proved (no answer)"); w.status = 0; return w; }
                if (!proved(h)) say("launch: the hybrid evaluator binding was not proved (" + std::to_string(h.status) + " " + h.code + ")");
            }
        }
    } else {
        say("launch: the evaluator binding waits (no proof of this computer yet)");
    }
    // A refused proof is never the final word: the ticket's answer (and the
    // wrapper's signed check after it) decide, each with its own sentence.
    if (!ops.ticket) { w.status = -1; return w; }
    if (out_of_time()) { say("launch: the time for the service's word is spent"); w.status = 0; return w; }
    const Answer t = ops.ticket();
    if (t.status == kNoAuthorization) return no_auth_word();
    return t;
}

} // namespace vclient::launch_reproof
