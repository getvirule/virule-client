// HYBRID QA (post-quantum spec I-5 (a), I-5a, I-7, W1, W2, W4; owner answer 3,
// OWNER RULING 2026-12-03 "Automatic one-time rollover"):
//   - the hybrid tester credential store (shared/qa_credential.hpp): the
//     separate file in v2_mvp qa_tester_credential's exact bytes, never mixed
//     with the legacy store; the `virule-qa-tester.h1` message (VIRULE_BACKEND
//     src/v1/qa.ts order); acceptance only under a `qa` key of the table;
//     the legacy store and the legacy grammar unchanged;
//   - the automatic pass (shared/qa_hybrid.hpp): the one-time rollover's call
//     shape and outcomes (enrolled, different key, closed, the ladder), the
//     hybrid credential request's shape, what is stored and what is refused.
// The signing, the sending and the stores are fakes or temp files; the
// credentials are signed with TEST keys. No network, no client process.

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "shared/qa_credential.hpp"
#include "shared/qa_hybrid.hpp"
#include "virule/core/pqc/hybrid_proof.hpp"
#include "../common/pqc_test_keys.hpp"

namespace qc = vclient::qa_credential;
namespace qh = vclient::qa_hybrid;
namespace pqc = virule::core::pqc;
namespace lp = virule::core::launch_policy;
namespace fs = std::filesystem;

static int g_pass = 0, g_fail = 0;
static void check(const std::string& name, bool ok) {
    if (ok) { ++g_pass; std::printf("ok   %s\n", name.c_str()); }
    else { ++g_fail; std::printf("FAIL %s\n", name.c_str()); }
}

static testkeys::Table g_table;

static const std::string ORG = "0123456789abcdef0123456789abcdef";
static const std::string ORG2 = "1123456789abcdef0123456789abcdef";
static const std::string TESTER = "fedcba9876543210fedcba9876543210";
static const std::string TESTER2 = "aedcba9876543210fedcba9876543210";
static const std::string MY_KEY = std::string(64, 'a');
static const std::string OTHER_KEY = std::string(64, 'b');
static const std::string MY_FPR = std::string(64, 'c');
static const std::string OTHER_FPR = std::string(64, 'd');
static const std::string BOUND = "2026-11-20T10:00:00Z";
static const std::string TS = "2026-12-03T12:00:00Z";

static std::string read_file(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

static qc::Entry legacy(const std::string& org, const std::string& tester, const std::string& key, const std::string& bound = BOUND) {
    qc::Entry e;
    e.organization_id = org;
    e.tester_id = tester;
    e.machine_key = key;
    e.bound_utc = bound;
    e.signature = std::string(128, '7');
    e.organization_name = "Studio";
    return e;
}

static qc::Entry h1(const std::string& kid, const std::string& org, const std::string& tester, const std::string& key,
                    const std::string& fpr, const std::string& bound = BOUND) {
    qc::Entry e;
    e.organization_id = org;
    e.tester_id = tester;
    e.machine_key = key;
    e.machine_mldsa_fpr = fpr;
    e.bound_utc = bound;
    e.organization_name = "Studio";
    e.signature = testkeys::sign(g_table.key(kid), lp::qa_tester_message_h1(kid, org, tester, key, fpr, bound));
    return e;
}

static std::string credential_answer(const qc::Entry& e) {
    return "{\"state\":\"verified\",\"organization_name\":\"Studio\",\"credential\":{\"organization_id\":\"" + e.organization_id +
           "\",\"tester_id\":\"" + e.tester_id + "\",\"machine_key\":\"" + e.machine_key + "\",\"machine_mldsa_fpr\":\"" +
           e.machine_mldsa_fpr + "\",\"bound_utc\":\"" + e.bound_utc + "\"},\"credential_signature\":\"" + e.signature +
           "\",\"doc_form\":\"h1\",\"server_time\":\"" + TS + "\"}";
}

// The pass's fakes: what it signs, sends and stores.
struct Fake {
    std::string key = MY_KEY;
    std::string fpr = MY_FPR;
    bool sign_ok = true;
    std::vector<qc::Entry> legacy_store;
    fs::path h1_dir;
    std::vector<std::pair<std::string, std::string>> posts; // route, body
    qh::Reply rollover_answer{ 200, "{\"enrolled\":true,\"mldsa_fpr\":\"" + std::string(64, 'c') + "\"}" };
    std::vector<qh::Reply> credential_answers;               // in order; then 403
    size_t credential_at = 0;
    std::vector<std::string> signed_messages;
};

static qh::Deps deps(Fake& f, const fs::path& record, std::int64_t now) {
    qh::Deps d;
    d.record_file = record;
    d.machine_key = [&f] { return f.key; };
    d.fingerprint = [&f] { return f.fpr; };
    d.sign_rollover = [&f](const std::string& ts, qh::RolloverProof& out) {
        if (!f.sign_ok) return false;
        f.signed_messages.push_back(pqc::rollover_message("api.example.dev", f.key, f.fpr, ts, pqc::kRolloverRoleTester));
        out.public_key = f.key;
        out.fingerprint = f.fpr;
        out.mldsa65_public_key = "PUB";
        out.ed25519_signature = std::string(128, 'e');
        out.mldsa65_signature = "MLSIG";
        return true;
    };
    d.sign_hybrid = [&f](const std::string& m, qh::HybridSigned& out) {
        if (!f.sign_ok) return false;
        f.signed_messages.push_back(m);
        out.public_key = f.key;
        out.signature = std::string(128, '5');
        out.member = "\"hybrid_proof\":{\"mldsa65_public_key\":\"P\",\"ed25519_signature\":\"E\",\"mldsa65_signature\":\"M\"}";
        return true;
    };
    d.post = [&f](const char* route, const std::string& body) {
        f.posts.push_back({ route, body });
        if (std::string(route) == qh::kRolloverRoute) return f.rollover_answer;
        if (f.credential_at < f.credential_answers.size()) return f.credential_answers[f.credential_at++];
        return qh::Reply{ 403, "{\"error\":{\"code\":\"not_authorized\"}}" };
    };
    d.legacy = [&f] { return f.legacy_store; };
    d.hybrid = [&f] { return qc::load_h1(f.h1_dir); };
    d.verify_h1 = [](const qc::Entry& e) { return qc::h1_signature_valid_in(g_table.data(), g_table.size(), e); };
    d.store_h1 = [&f](const qc::Entry& e) { return qc::save_h1(f.h1_dir, e); };
    d.timestamp = [] { return TS; };
    d.now = now;
    return d;
}

static int count_route(const Fake& f, const char* route) {
    int n = 0;
    for (const auto& p : f.posts) n += p.first == route ? 1 : 0;
    return n;
}

int main() {
    g_table.keys.push_back(testkeys::make("s-qa-1", pqc::Purpose::Qa));
    g_table.keys.push_back(testkeys::make("s-eval-1", pqc::Purpose::Eval));
    g_table.build();
    const testkeys::TestKey outsider = testkeys::make("s-qa-2", pqc::Purpose::Qa); // not in the table

    const fs::path dir = fs::temp_directory_path() / ("virule-qa-hybrid-test-" + std::to_string((long long)time(nullptr)));
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    int n = 0;
    auto fresh = [&](const char* what) { return dir / (std::string(what) + "_" + std::to_string(++n)); };
    const std::int64_t T = 1796400000;

    // ================================================== the credential stores
    {
        check("the h1 message is the service's order (fpr after the machine key)",
            lp::qa_tester_message_h1("s-qa-1", ORG, TESTER, MY_KEY, MY_FPR, BOUND) ==
            "virule-qa-tester.h1|s-qa-1|" + ORG + "|" + TESTER + "|" + MY_KEY + "|" + MY_FPR + "|" + BOUND);
        check("the legacy grammar is unchanged",
            qc::credential_message(legacy(ORG, TESTER, MY_KEY)) == "virule-qa-tester.v2|" + ORG + "|" + TESTER + "|" + MY_KEY + "|" + BOUND);
        check("the stores are separate files", std::string(qc::kFileName) == "qa_tester.cred" &&
            std::string(qc::kH1FileName) == "qa_tester_h1.cred" && std::string(qc::kH1TestFileName) == "qa_tester_h1_test.cred");

        const fs::path sec = fresh("security");
        const qc::Entry good = h1("s-qa-1", ORG, TESTER, MY_KEY, MY_FPR);
        check("a hybrid credential signed by the qa key verifies", qc::h1_signature_valid_in(g_table.data(), g_table.size(), good));
        check("...and is never verified as legacy", !qc::signature_valid(good));
        check("the legacy store refuses a hybrid credential", !qc::save(sec, good) && !fs::exists(sec / qc::kFileName));
        check("the hybrid store refuses a legacy credential", !qc::save_h1(sec, legacy(ORG, TESTER, MY_KEY)) && !fs::exists(sec / qc::kH1FileName));
        qc::Entry nofpr = good;
        nofpr.machine_mldsa_fpr.clear();
        check("the hybrid store refuses an entry without a fingerprint", !qc::save_h1(sec, nofpr));
        check("the hybrid store takes a hybrid credential", qc::save_h1(sec, good));
        const std::string expect = "{\"version\":1,\"form\":\"h1\",\"credentials\":[{\"organization_id\":\"" + ORG +
            "\",\"tester_id\":\"" + TESTER + "\",\"machine_key\":\"" + MY_KEY + "\",\"machine_mldsa_fpr\":\"" + MY_FPR +
            "\",\"bound_utc\":\"" + BOUND + "\",\"signature\":\"" + good.signature + "\",\"organization_name\":\"Studio\"}]}";
        check("its bytes are v2_mvp qa_tester_credential's h1 format exactly", read_file(sec / qc::kH1FileName) == expect);
        const auto back = qc::load_h1(sec);
        check("it reads back with its fingerprint", back.size() == 1 && back[0].machine_mldsa_fpr == MY_FPR &&
            back[0].signature == good.signature && qc::h1_signature_valid_in(g_table.data(), g_table.size(), back[0]));
        check("the legacy reader never sees it", qc::load(sec).empty());
        check("a legacy credential saves to the legacy store", qc::save(sec, legacy(ORG, TESTER, MY_KEY)));
        check("the legacy store's bytes are exactly as before (no form marker, no fingerprint)",
            read_file(sec / qc::kFileName) == "{\"version\":1,\"credentials\":[{\"organization_id\":\"" + ORG + "\",\"tester_id\":\"" +
            TESTER + "\",\"machine_key\":\"" + MY_KEY + "\",\"bound_utc\":\"" + BOUND + "\",\"signature\":\"" +
            std::string(128, '7') + "\",\"organization_name\":\"Studio\"}]}");
        check("saving the hybrid credential left the legacy entry for the same relationship in place",
            qc::load(sec).size() == 1 && qc::load_h1(sec).size() == 1);
        const qc::Entry newer = h1("s-qa-1", ORG, TESTER, MY_KEY, MY_FPR, "2026-12-01T00:00:00Z");
        check("a newer hybrid credential replaces the earlier one of the relationship",
            qc::save_h1(sec, newer) && qc::load_h1(sec).size() == 1 && qc::load_h1(sec)[0].bound_utc == "2026-12-01T00:00:00Z");
        check("another relationship is kept beside it",
            qc::save_h1(sec, h1("s-qa-1", ORG2, TESTER2, MY_KEY, MY_FPR)) && qc::load_h1(sec).size() == 2);

        auto tampered = [&](void (*mut)(qc::Entry&)) { qc::Entry e = good; mut(e); return qc::h1_signature_valid_in(g_table.data(), g_table.size(), e); };
        check("a tampered organization is refused", !tampered([](qc::Entry& e) { e.organization_id = ORG2; }));
        check("a tampered tester is refused", !tampered([](qc::Entry& e) { e.tester_id = TESTER2; }));
        check("a tampered machine key is refused", !tampered([](qc::Entry& e) { e.machine_key = OTHER_KEY; }));
        check("a tampered fingerprint is refused", !tampered([](qc::Entry& e) { e.machine_mldsa_fpr = OTHER_FPR; }));
        check("a tampered binding instant is refused", !tampered([](qc::Entry& e) { e.bound_utc = "2026-11-20T10:00:01Z"; }));
        qc::Entry by_eval = good;
        by_eval.signature = testkeys::sign(g_table.key("s-eval-1"),
            lp::qa_tester_message_h1("s-eval-1", ORG, TESTER, MY_KEY, MY_FPR, BOUND));
        check("a credential signed by a key of another purpose (eval) is refused",
            !qc::h1_signature_valid_in(g_table.data(), g_table.size(), by_eval));
        qc::Entry by_outsider = good;
        by_outsider.signature = testkeys::sign(outsider, lp::qa_tester_message_h1("s-qa-2", ORG, TESTER, MY_KEY, MY_FPR, BOUND));
        check("a credential signed by a key outside the table is refused",
            !qc::h1_signature_valid_in(g_table.data(), g_table.size(), by_outsider));
        qc::Entry old_order = good;
        old_order.signature = testkeys::sign(g_table.key("s-qa-1"),
            "virule-qa-tester.h1|s-qa-1|" + ORG + "|" + TESTER + "|" + MY_KEY + "|" + BOUND + "|" + MY_FPR);
        check("a credential over another field order is refused", !qc::h1_signature_valid_in(g_table.data(), g_table.size(), old_order));
        check("this build's own table refuses a test-signed credential", !qc::h1_signature_valid(good));
    }

    // ================================================== the automatic pass
    {
        // Nothing to roll over: no legacy credential of this machine.
        Fake f;
        f.h1_dir = fresh("h1");
        f.legacy_store = { legacy(ORG, TESTER, OTHER_KEY) };
        qh::Deps d = deps(f, fresh("rec"), T);
        const qh::Result r = qh::run(d);
        check("no credential bound to this machine: no call at all", !r.ran && f.posts.empty());
    }
    {
        Fake f;
        f.h1_dir = fresh("h1");
        f.legacy_store = { legacy(ORG, TESTER, MY_KEY) };
        f.fpr = "";
        qh::Deps d = deps(f, fresh("rec"), T);
        check("the ML-DSA key unavailable: no call (never a legacy-only enrollment)", !qh::run(d).ran && f.posts.empty());
    }
    {
        Fake f;
        f.h1_dir = fresh("h1");
        f.legacy_store = { legacy(ORG, TESTER, MY_KEY) };
        f.key = "";
        qh::Deps d = deps(f, fresh("rec"), T);
        check("no usable machine credential: no call", !qh::run(d).ran && f.posts.empty());
    }
    {
        // THE ONE-TIME ROLLOVER and the credential, the whole exchange.
        Fake f;
        f.h1_dir = fresh("h1");
        f.legacy_store = { legacy(ORG, TESTER, MY_KEY), legacy(ORG2, TESTER2, MY_KEY) };
        const qc::Entry issued = h1("s-qa-1", ORG, TESTER, MY_KEY, MY_FPR);
        f.credential_answers = { { 200, credential_answer(issued) }, { 403, "{\"error\":{\"code\":\"not_authorized\"}}" } };
        const fs::path rec = fresh("rec");
        qh::Deps d = deps(f, rec, T);
        const qh::Result r = qh::run(d);
        check("the pass ran", r.ran);
        check("one rollover call", count_route(f, qh::kRolloverRoute) == 1);
        check("the rollover body is W4's exactly", !f.posts.empty() && f.posts[0].second ==
            "{\"public_key\":\"" + MY_KEY + "\",\"mldsa65_public_key\":\"PUB\",\"timestamp\":\"" + TS +
            "\",\"ed25519_signature\":\"" + std::string(128, 'e') + "\",\"mldsa65_signature\":\"MLSIG\",\"role\":\"tester\"}");
        check("the enrollment message is the spec's (role tester last)",
            !f.signed_messages.empty() && f.signed_messages[0] ==
            "virule-machine-rollover.h1|api.example.dev|" + MY_KEY + "|" + MY_FPR + "|" + TS + "|tester");
        check("the record is per role (tester)", read_file(rec).find("\"role\":\"tester\"") != std::string::npos);
        check("enrolled is recorded", qh::load(rec).outcome == "enrolled" && r.rollover == qh::Step::enrolled);
        check("one credential request per relationship lacking one", count_route(f, qh::kCredentialRoute) == 2 && r.asked == 2);
        check("the credential request carries the legacy trio and the hybrid proof (W1)",
            f.posts.size() >= 2 && f.posts[1].second ==
            "{\"organization_id\":\"" + ORG + "\",\"tester_id\":\"" + TESTER + "\",\"developer_public_key\":\"" + MY_KEY +
            "\",\"timestamp\":\"" + TS + "\",\"developer_signature\":\"" + std::string(128, '5') +
            "\",\"hybrid_proof\":{\"mldsa65_public_key\":\"P\",\"ed25519_signature\":\"E\",\"mldsa65_signature\":\"M\"}}");
        check("its legacy message is virule-qa-credential.v1|org|tester|timestamp",
            f.signed_messages.size() >= 2 && f.signed_messages[1] == "virule-qa-credential.v1|" + ORG + "|" + TESTER + "|" + TS);
        check("the verified credential was stored; the refused one was not", r.stored == 1 && qc::load_h1(f.h1_dir).size() == 1 &&
            qc::load_h1(f.h1_dir)[0].organization_id == ORG);

        // The next pass: no second enrollment; only the missing credential is asked for.
        Fake g;
        g.h1_dir = f.h1_dir;
        g.legacy_store = f.legacy_store;
        qh::Deps d2 = deps(g, rec, T + 600);
        const qh::Result r2 = qh::run(d2);
        check("the rollover is ONE-TIME (no call once enrolled)", count_route(g, qh::kRolloverRoute) == 0 && r2.rollover == qh::Step::enrolled);
        check("a held hybrid credential is not asked for again; the refused one is", r2.asked == 1 && g.posts.size() == 1 &&
            g.posts[0].second.find(ORG2) != std::string::npos);

        // A re-binding (a new instant) asks again.
        Fake h;
        h.h1_dir = f.h1_dir;
        h.legacy_store = { legacy(ORG, TESTER, MY_KEY, "2026-12-02T00:00:00Z") };
        qh::Deps d3 = deps(h, rec, T + 700);
        check("a re-bound relationship asks for its new hybrid credential", qh::run(d3).asked == 1);

        // PER ROLE: an enrolled record written before the role existed (no
        // "role") reads as nothing, so the tester enrollment is made again.
        {
            std::ofstream old(rec, std::ios::binary | std::ios::trunc);
            old << "{\"version\":1,\"ed25519\":\"" << MY_KEY << "\",\"mldsa_fpr\":\"" << MY_FPR
                << "\",\"outcome\":\"enrolled\",\"failures\":0,\"next_attempt\":0,\"updated\":1}";
        }
        check("a role-less record is not a tester enrollment", qh::load(rec).outcome.empty());
        Fake k;
        k.h1_dir = f.h1_dir;
        k.legacy_store = f.legacy_store;
        qh::Deps d4 = deps(k, rec, T + 800);
        check("...so the tester enrollment is sent again, with its role",
              qh::run(d4).rollover == qh::Step::enrolled && count_route(k, qh::kRolloverRoute) == 1 &&
              k.posts[0].second.find("\"role\":\"tester\"") != std::string::npos);
    }
    {
        // A sandboxed run right after its own redemption: the credential step only.
        Fake f;
        f.h1_dir = fresh("h1");
        f.legacy_store = { legacy(ORG, TESTER, MY_KEY) };
        f.credential_answers = { { 200, credential_answer(h1("s-qa-1", ORG, TESTER, MY_KEY, MY_FPR)) } };
        const fs::path rec = fresh("rec");
        qh::Deps d = deps(f, rec, T);
        d.rollover = false;
        const qh::Result r = qh::run(d);
        check("without the rollover step: no enrollment is sent and none recorded",
            count_route(f, qh::kRolloverRoute) == 0 && !fs::exists(rec));
        check("...while the hybrid credential is still asked for and stored", r.asked == 1 && r.stored == 1);
    }
    {
        // Final refusals.
        for (const auto& c : { std::make_pair(409UL, std::string("{\"error\":{\"code\":\"different_key_enrolled\"}}")),
                               std::make_pair(403UL, std::string("{\"error\":{\"code\":\"rollover_closed\"}}")) }) {
            Fake f;
            f.h1_dir = fresh("h1");
            f.legacy_store = { legacy(ORG, TESTER, MY_KEY) };
            f.rollover_answer = { c.first, c.second };
            const fs::path rec = fresh("rec");
            qh::Deps d = deps(f, rec, T);
            (void)qh::run(d);
            const std::string outcome = qh::load(rec).outcome;
            check("a " + std::to_string(c.first) + " is final (" + outcome + ")",
                outcome == (c.first == 409 ? "different_key" : "closed"));
            Fake g;
            g.h1_dir = f.h1_dir;
            g.legacy_store = f.legacy_store;
            qh::Deps d2 = deps(g, rec, T + 100000000);
            const qh::Result r2 = qh::run(d2);
            check("...never retried, and silent", count_route(g, qh::kRolloverRoute) == 0 && r2.rollover == qh::Step::refused);
            check("...while the hybrid credential is still asked for (a hybrid redeem needs no rollover)",
                count_route(g, qh::kCredentialRoute) == 1);
        }
    }
    {
        // The ladder.
        Fake f;
        f.h1_dir = fresh("h1");
        f.legacy_store = { legacy(ORG, TESTER, MY_KEY) };
        f.rollover_answer = { 503, "" };
        const fs::path rec = fresh("rec");
        qh::Deps d = deps(f, rec, T);
        (void)qh::run(d);
        const qh::Record r1 = qh::load(rec);
        check("an unanswered rollover waits on the ladder", r1.outcome.empty() && r1.failures == 1 && r1.next_attempt == T + 60);
        Fake g;
        g.h1_dir = f.h1_dir;
        g.legacy_store = f.legacy_store;
        qh::Deps d2 = deps(g, rec, T + 30);
        check("before the step: no rollover call", qh::run(d2).rollover == qh::Step::waiting && count_route(g, qh::kRolloverRoute) == 0);
        Fake h;
        h.h1_dir = f.h1_dir;
        h.legacy_store = f.legacy_store;
        qh::Deps d3 = deps(h, rec, T + 60);
        check("at the step: tried again, enrolled", qh::run(d3).rollover == qh::Step::enrolled && count_route(h, qh::kRolloverRoute) == 1);
        Fake w;
        w.h1_dir = fresh("h1");
        w.legacy_store = f.legacy_store;
        w.rollover_answer = { 200, "{\"enrolled\":true,\"mldsa_fpr\":\"" + OTHER_FPR + "\"}" };
        const fs::path rec2 = fresh("rec");
        qh::Deps d4 = deps(w, rec2, T);
        (void)qh::run(d4);
        check("an `enrolled` naming another fingerprint is not taken as enrolled", qh::load(rec2).outcome.empty());
        Fake k;
        k.h1_dir = fresh("h1");
        k.legacy_store = f.legacy_store;
        k.fpr = OTHER_FPR;
        qh::Deps d5 = deps(k, rec, T + 90);
        check("a NEW sidecar (another fingerprint) enrolls again (the service decides: 409 if one is enrolled)",
            count_route(k, qh::kRolloverRoute) == 0 && qh::run(d5).ran && count_route(k, qh::kRolloverRoute) == 1);
        check("qa_hybrid ladder's last step repeats", qh::backoff_seconds(50) == 21600);
    }
    {
        // What a credential answer must be.
        auto stored_after = [&](const qh::Reply& answer) {
            Fake f;
            f.h1_dir = fresh("h1");
            f.legacy_store = { legacy(ORG, TESTER, MY_KEY) };
            f.credential_answers = { answer };
            qh::Deps d = deps(f, fresh("rec"), T);
            return qh::run(d).stored;
        };
        const qc::Entry good = h1("s-qa-1", ORG, TESTER, MY_KEY, MY_FPR);
        check("a verified answer is stored", stored_after({ 200, credential_answer(good) }) == 1);
        check("an answer naming another machine key is refused", stored_after({ 200, credential_answer(h1("s-qa-1", ORG, TESTER, OTHER_KEY, MY_FPR)) }) == 0);
        check("an answer naming another fingerprint is refused", stored_after({ 200, credential_answer(h1("s-qa-1", ORG, TESTER, MY_KEY, OTHER_FPR)) }) == 0);
        check("an answer for another relationship is refused", stored_after({ 200, credential_answer(h1("s-qa-1", ORG2, TESTER, MY_KEY, MY_FPR)) }) == 0);
        qc::Entry eval_signed = good;
        eval_signed.signature = testkeys::sign(g_table.key("s-eval-1"), lp::qa_tester_message_h1("s-eval-1", ORG, TESTER, MY_KEY, MY_FPR, BOUND));
        check("an answer signed by another purpose's key is refused", stored_after({ 200, credential_answer(eval_signed) }) == 0);
        qc::Entry legacy_sig = good;
        legacy_sig.signature = std::string(128, '9');
        check("an answer with a legacy signature is refused", stored_after({ 200, credential_answer(legacy_sig) }) == 0);
        std::string no_form = credential_answer(good);
        no_form.replace(no_form.find("\"doc_form\":\"h1\""), 15, "\"doc_form\":\"v2\"");
        check("an answer without doc_form h1 is refused", stored_after({ 200, no_form }) == 0);
        check("a 403 (not hybrid yet) stores nothing", stored_after({ 403, "{\"error\":{\"code\":\"not_authorized\"}}" }) == 0);
        check("a 503 hybrid_unavailable stores nothing", stored_after({ 503, "{\"error\":{\"code\":\"hybrid_unavailable\"}}" }) == 0);
    }
    {
        // The record file.
        const fs::path rec = fresh("rec");
        { std::ofstream o(rec, std::ios::binary); o << "garbage"; }
        check("an unreadable record is no record", qh::load(rec).ed25519.empty());
        qh::Record r;
        r.ed25519 = MY_KEY;
        r.mldsa_fpr = MY_FPR;
        r.outcome = "enrolled";
        r.updated = T;
        check("the record saves and reads back", qh::save(rec, r) && qh::load(rec).outcome == "enrolled" && qh::load(rec).mldsa_fpr == MY_FPR);
        check("the record holds no signature", read_file(rec).find(std::string(128, 'e')) == std::string::npos);
        r.outcome = "bogus";
        check("an unknown outcome reads as no record", qh::save(rec, r) && qh::load(rec).ed25519.empty());
    }

    fs::remove_all(dir, ec);
    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
