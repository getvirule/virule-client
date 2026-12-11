// THE A2 RE-PROOF BEFORE EVERY PLAY (client/launch_reproof.hpp; owner brief
// 2026-12-11, A2). Pure: every operation is a fake that records its call.
#include "client/launch_reproof.hpp"

#include <cstdio>
#include <string>
#include <vector>

namespace lr = vclient::launch_reproof;
static int g_pass = 0, g_fail = 0;
static void check(const char* what, bool ok) {
    if (ok) { ++g_pass; std::printf("  ok   %s\n", what); } else { ++g_fail; std::printf("  FAIL %s\n", what); }
}

struct World {
    bool signed_in = true, cred = true, h1 = false, can_prove = true, can_hybrid = true;
    lr::Answer prove{ 200, "", "" }, hybrid{ 200, "", "" }, ticket{ 200, "", "" };
    std::vector<std::string> calls;
    int budget_steps = -1;               // -1 = unbounded; else steps allowed
    bool sign_out_on_no_auth = false;    // the refusal of the refresh signed out
    lr::Answer run() {
        lr::Ops o;
        o.signed_in = [this] { return signed_in; };
        if (budget_steps >= 0) o.time_left = [this] { return (int)calls.size() < budget_steps; };
        o.credential_held = [this] { return cred; };
        o.hybrid_credential_held = [this] { return h1; };
        if (can_prove) o.prove = [this] {
            calls.push_back("prove");
            if (prove.status == lr::kNoAuthorization && sign_out_on_no_auth) signed_in = false;
            return prove;
        };
        if (can_hybrid) o.prove_hybrid = [this] { calls.push_back("hybrid"); return hybrid; };
        o.ticket = [this] { calls.push_back("ticket"); return ticket; };
        o.log = [](const std::string&) {};
        return lr::word(o);
    }
    std::string seq() const { std::string s; for (auto& c : calls) s += c + ";"; return s; }
};

int main() {
    {   World w; w.signed_in = false; const auto a = w.run();
        check("signed out, credential held: refused as signed_out, nothing asked", a.status == -1 && a.code == "signed_out" && w.calls.empty()); }
    {   World w; w.signed_in = false; w.cred = false; const auto a = w.run();
        check("signed out, no credential (development simulation): not asked, the wrapper decides", a.status == -1 && a.code.empty() && w.calls.empty()); }
    {   World w; const auto a = w.run();
        check("signed in: the binding is proved BEFORE the ticket", w.seq() == "prove;ticket;" && a.status == 200); }
    {   World w; w.h1 = true; w.run();
        check("signed in with a hybrid credential: legacy proof, hybrid proof, then the ticket", w.seq() == "prove;hybrid;ticket;"); }
    {   World w; w.h1 = false; w.run();
        check("no hybrid credential: no hybrid proof", w.seq() == "prove;ticket;"); }
    {   World w; w.prove.status = 0; const auto a = w.run();
        check("proof with no answer: offline at once, no ticket", a.status == 0 && w.seq() == "prove;"); }
    {   World w; w.h1 = true; w.hybrid.status = 0; const auto a = w.run();
        check("hybrid proof with no answer: offline at once, no ticket", a.status == 0 && w.seq() == "prove;hybrid;"); }
    {   World w; w.prove = { 403, "forbidden", "No." }; w.ticket = { 403, "not_authorized", "Not yours." }; const auto a = w.run();
        check("a refused proof is not the final word: the ticket's refusal is", w.seq() == "prove;ticket;" && a.status == 403 && a.code == "not_authorized" && a.message == "Not yours."); }
    {   World w; w.h1 = true; w.prove.status = 403; w.run();
        check("a refused legacy proof skips the hybrid proof", w.seq() == "prove;ticket;"); }
    {   World w; w.ticket = { 409, "security_hold", "" }; const auto a = w.run();
        check("the ticket's hold still comes through", a.status == 409 && a.code == "security_hold"); }
    {   World w; w.can_prove = false; const auto a = w.run();
        check("no proof of this computer yet: the ticket still asked", w.seq() == "ticket;" && a.status == 200); }
    {   World w; w.cred = false; w.run();
        check("signed in, no evaluator credential: nothing to prove, the ticket asked", w.seq() == "ticket;"); }
    {   World w; w.prove.status = 201; w.h1 = true; w.run();
        check("201 counts as proved", w.seq() == "prove;hybrid;ticket;"); }
    {   World w; w.prove.status = lr::kNoAuthorization; w.sign_out_on_no_auth = true; const auto a = w.run();
        check("revoked device: the refresh refused signed out -> signed_out, never offline", a.status == -1 && a.code == "signed_out" && w.seq() == "prove;"); }
    {   World w; w.prove.status = lr::kNoAuthorization; const auto a = w.run();
        check("no authorization, still signed in: not asked, the wrapper decides (never offline)", a.status == -1 && a.code.empty()); }
    {   World w; w.ticket.status = lr::kNoAuthorization; const auto a = w.run();
        check("no authorization for the ticket: the wrapper decides, as before A2", a.status == -1 && a.code.empty()); }
    {   World w; w.h1 = true; w.budget_steps = 1; const auto a = w.run();
        check("budget spent after the proof: no hybrid proof, no ticket, offline", a.status == 0 && w.seq() == "prove;"); }
    {   World w; w.budget_steps = 0; const auto a = w.run();
        check("budget spent before anything: offline, nothing asked", a.status == 0 && w.calls.empty()); }
    {   World w; w.h1 = true; w.budget_steps = 3; const auto a = w.run();
        check("budget enough: all three steps", a.status == 200 && w.seq() == "prove;hybrid;ticket;"); }
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
