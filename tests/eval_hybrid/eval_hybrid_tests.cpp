// THE HYBRID EVALUATION CHAIN (client/transfers.hpp ensure_hybrid_chain;
// post-quantum spec I-4, W1 to W3; VIRULE_BACKEND src/evaluations/authorize.ts,
// staging only): after the legacy chain (unchanged: the legacy ticket, the
// legacy bind, evaluator.cred, ticket.json), the evaluator credential asked
// again WITH the hybrid proof and the hybrid ticket asked with it, each
// written to its own file only when it verifies under an `eval` key of the
// table and names THIS computer's two keys; never a reason the legacy chain
// fails, and nothing written by a Service that cannot make or verify hybrid
// forms. The service is an in-memory stand-in signing with TEST keys.
// Built OUTSIDE the repository (it links the malware scanner through
// transfers.hpp; VIRULE\docs\specs\antivirus-reputation.md).

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "client/transfers.hpp"
#include "../common/pqc_test_keys.hpp"

namespace tr = vclient::transfers;
namespace pqc = virule::core::pqc;
namespace lp = virule::core::launch_policy;
namespace fs = std::filesystem;

static int g_pass = 0, g_fail = 0;
static void check(const std::string& name, bool ok) {
    if (ok) { ++g_pass; std::printf("ok   %s\n", name.c_str()); }
    else { ++g_fail; std::printf("FAIL %s\n", name.c_str()); }
}

static testkeys::Table g_table;

static const std::string AID = std::string(32, 'a');
static const std::string EVID = std::string(32, 'e');
static const std::string GAME = std::string(32, '7');
static const std::string MACHINE = std::string(64, '1');
static const std::string FPR = std::string(64, '2');
static const std::string ACCEPTED = "2026-10-20T10:00:00Z";
static const std::string HYBRID_BOUND = "2026-12-03T10:00:00Z";
static const std::string MEMBER = "\"hybrid_proof\":{\"mldsa65_public_key\":\"P\",\"ed25519_signature\":\"E\",\"mldsa65_signature\":\"M\"}";

static std::string read_file(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

// The service: the legacy chain as today, the hybrid forms as authorize.ts.
struct HybridService final : tr::Service {
    bool hybrid_capable = true;     // the production Service; false = the default (harness) behaviour
    std::string kid = "s-eval-1";   // the key the service signs hybrid documents with
    std::string answer_fpr = FPR;   // the fingerprint the credential names
    std::string answer_key = MACHINE;
    std::string ticket_aid = AID;
    unsigned long hybrid_bind_status = 201;
    int hybrid_binds = 0;
    unsigned long hybrid_ticket_status = 200;
    bool legacy_sig_in_hybrid = false;
    std::string error_code_401 = "clock_skew";
    std::string error_body(unsigned long status) const {
        const std::string code = status == 503 ? "hybrid_unavailable" : status == 401 ? error_code_401 : "internal";
        return "{\"error\":{\"code\":\"" + code + "\",\"message\":\"x\"}}";
    }
    std::vector<std::string> calls;
    std::string last_hybrid_bind, last_ticket_post;
    bool signed_in(std::string& out) override { out = "eva@example.com"; return true; }
    tr::Reply call(const char* method, const std::string& path, const std::string& body,
                   const std::string&, const std::vector<tr::Header>&) override {
        calls.push_back(std::string(method) + " " + path);
        tr::Reply r;
        const bool hybrid = body.find("\"hybrid_proof\"") != std::string::npos;
        if (std::string(method) == "GET" && path == "/v1/assignments/" + AID + "/ticket") {
            r.status = 200;
            r.body = "{\"ticket\":{\"assignment_id\":\"" + AID + "\",\"evaluator_id\":\"" + EVID + "\",\"game_uuid\":\"" + GAME +
                     "\",\"accepted_utc\":\"" + ACCEPTED + "\",\"signature\":\"" + std::string(128, 'f') + "\"}}";
            return r;
        }
        if (std::string(method) == "POST" && path == "/v1/assignments/credential" && !hybrid) {
            r.status = 200;
            r.body = "{\"credential\":{\"version\":1,\"evaluator_id\":\"" + EVID + "\",\"machine_key\":\"" + MACHINE +
                     "\",\"bound_utc\":\"2026-10-20T10:00:00Z\",\"signature\":\"" + std::string(128, 'c') + "\"}}";
            return r;
        }
        if (std::string(method) == "POST" && path == "/v1/assignments/credential" && hybrid) {
            last_hybrid_bind = body;
            ++hybrid_binds;
            r.status = hybrid_bind_status;
            const std::string sig = legacy_sig_in_hybrid ? std::string(128, 'c') :
                testkeys::sign(g_table.key(kid), lp::evaluator_message_h1(kid, EVID, answer_key, answer_fpr, HYBRID_BOUND));
            r.body = "{\"credential\":{\"version\":1,\"evaluator_id\":\"" + EVID + "\",\"machine_key\":\"" + answer_key +
                     "\",\"machine_mldsa_fpr\":\"" + answer_fpr + "\",\"bound_utc\":\"" + HYBRID_BOUND + "\",\"signature\":\"" + sig +
                     "\",\"doc_form\":\"h1\"},\"doc_form\":\"h1\"}";
            if (r.status != 200 && r.status != 201) r.body = error_body(r.status);
            return r;
        }
        if (std::string(method) == "POST" && path == "/v1/assignments/" + AID + "/ticket") {
            last_ticket_post = body;
            r.status = hybrid_ticket_status;
            const std::string sig = testkeys::sign(g_table.key(kid),
                lp::evaluation_assignment_message_h1(kid, ticket_aid, EVID, GAME, ACCEPTED));
            r.body = "{\"ticket\":{\"version\":1,\"assignment_id\":\"" + ticket_aid + "\",\"evaluator_id\":\"" + EVID +
                     "\",\"game_uuid\":\"" + GAME + "\",\"accepted_utc\":\"" + ACCEPTED + "\",\"signature\":\"" + sig +
                     "\",\"doc_form\":\"h1\"},\"doc_form\":\"h1\"}";
            if (r.status != 200) r.body = error_body(r.status);
            return r;
        }
        r.status = 404;
        return r;
    }
    bool get_range_to_file(const std::string&, std::uint64_t, std::uint64_t, FILE*, std::uint64_t&, unsigned long& status_out,
                           const std::function<bool()>&) override { status_out = 0; return false; }
    std::string machine_key() override { return MACHINE; }
    std::string machine_bind_body(const std::string&) override {
        return "{\"machine_key\":\"" + MACHINE + "\",\"timestamp\":\"t\",\"machine_signature\":\"" + std::string(128, '9') + "\"}";
    }
    std::string machine_bind_body_hybrid(const std::string& role) override {
        if (!hybrid_capable) return "";
        std::string b = machine_bind_body(role);
        b.pop_back();
        return b + "," + MEMBER + "}";
    }
    std::string machine_fingerprint() override { return hybrid_capable ? FPR : std::string(); }
    bool eval_h1_valid(const std::string& message, const std::string& token) override {
        return hybrid_capable &&
               pqc::verify_hybrid_in(g_table.data(), g_table.size(), pqc::Purpose::Eval, message, token) == pqc::HybridResult::Valid;
    }
};

// The default Service (no hybrid overrides): what a harness or an older
// stand-in is.
struct PlainService final : tr::Service {
    int hybrid_posts = 0;
    bool signed_in(std::string& out) override { out = "eva@example.com"; return true; }
    tr::Reply call(const char*, const std::string&, const std::string& body, const std::string&, const std::vector<tr::Header>&) override {
        if (body.find("hybrid_proof") != std::string::npos) ++hybrid_posts;
        return tr::Reply{ 404, "" };
    }
    bool get_range_to_file(const std::string&, std::uint64_t, std::uint64_t, FILE*, std::uint64_t&, unsigned long& status_out,
                           const std::function<bool()>&) override { status_out = 0; return false; }
    std::string machine_key() override { return MACHINE; }
};

int main() {
    g_table.keys.push_back(testkeys::make("s-eval-1", pqc::Purpose::Eval));
    g_table.keys.push_back(testkeys::make("s-qa-1", pqc::Purpose::Qa));
    g_table.build();

    const fs::path base = fs::temp_directory_path() / ("virule-eval-hybrid-test-" + std::to_string((long long)time(nullptr)));
    std::error_code ec;
    fs::remove_all(base, ec);
    int n = 0;
    auto fresh_root = [&] { const fs::path r = base / ("root_" + std::to_string(++n)); fs::create_directories(r, ec); return r; };
    auto cfg_for = [](const fs::path& root, tr::Service* s) {
        tr::DriverConfig c;
        c.root = root;
        c.service = s;
        c.log = [](const std::string&) {};
        return c;
    };

    check("the hybrid files are separate from the legacy ones",
        tr::detail::credential_h1_path(fs::path("R")) != tr::detail::credential_path(fs::path("R")) &&
        tr::detail::ticket_h1_path(fs::path("R"), AID) != tr::detail::ticket_path(fs::path("R"), AID));

    // ---- the whole launch chain: legacy as today, hybrid beside it
    {
        const fs::path root = fresh_root();
        HybridService svc;
        const tr::DriverConfig cfg = cfg_for(root, &svc);
        const tr::detail::ChainOutcome r = tr::detail::ensure_launch_chain(cfg, AID, "C:\\Games\\g", "g.exe", "rev1");
        check("the launch chain succeeds", r.ok);
        const std::string cred = read_file(tr::detail::credential_path(root));
        check("the LEGACY credential is written exactly as before",
            cred == "{\"version\":1,\"evaluator_id\":\"" + EVID + "\",\"machine_key\":\"" + MACHINE +
                    "\",\"bound_utc\":\"2026-10-20T10:00:00Z\",\"signature\":\"" + std::string(128, 'c') + "\"}\n");
        check("the LEGACY ticket keeps its 128-hex signature", read_file(tr::detail::ticket_path(root, AID)).find(std::string(128, 'f')) != std::string::npos);
        const std::string hcred = read_file(tr::detail::credential_h1_path(root));
        check("the hybrid credential is written beside it", hcred.rfind("{\"version\":1,\"form\":\"h1\",\"evaluator_id\":\"" + EVID +
            "\",\"machine_key\":\"" + MACHINE + "\",\"machine_mldsa_fpr\":\"" + FPR + "\",\"bound_utc\":\"" + HYBRID_BOUND +
            "\",\"signature\":\"vh1.s-eval-1.", 0) == 0);
        const std::string hticket = read_file(tr::detail::ticket_h1_path(root, AID));
        check("the hybrid ticket is written beside the legacy one", hticket.rfind("{\"version\":1,\"form\":\"h1\",\"assignment_id\":\"" + AID +
            "\",\"evaluator_id\":\"" + EVID + "\",\"game_uuid\":\"" + GAME + "\",\"accepted_utc\":\"" + ACCEPTED +
            "\",\"signature\":\"vh1.s-eval-1.", 0) == 0 &&
            hticket.find("\"install_path\":\"C:\\\\Games\\\\g\",\"launch_exe\":\"g.exe\",\"revision_id\":\"rev1\"") != std::string::npos);
        check("the hybrid bind carried the hybrid proof beside the legacy proof (W1)",
            svc.last_hybrid_bind.find("\"machine_signature\":\"") != std::string::npos && svc.last_hybrid_bind.find(MEMBER) != std::string::npos);
        check("the hybrid ticket was asked with the hybrid credential (legacy field names, W3)",
            svc.last_ticket_post.rfind("{\"credential\":{\"evaluator_id\":\"" + EVID + "\",\"machine_key\":\"" + MACHINE +
                "\",\"machine_mldsa_fpr\":\"" + FPR + "\",\"bound_utc\":\"" + HYBRID_BOUND + "\",\"signature\":\"vh1.", 0) == 0);
        check("the order: legacy ticket, legacy bind, hybrid bind, hybrid ticket",
            svc.calls.size() == 4 && svc.calls[0] == "GET /v1/assignments/" + AID + "/ticket" &&
            svc.calls[1] == "POST /v1/assignments/credential" && svc.calls[2] == "POST /v1/assignments/credential" &&
            svc.calls[3] == "POST /v1/assignments/" + AID + "/ticket");
    }

    // ---- refusals: nothing hybrid is written, the legacy chain stands
    struct Case { const char* what; void (*set)(HybridService&); };
    const Case cases[] = {
        { "a credential naming another fingerprint", [](HybridService& s) { s.answer_fpr = std::string(64, '3'); } },
        { "a credential naming another machine key", [](HybridService& s) { s.answer_key = std::string(64, '4'); } },
        { "a credential signed by a key of another purpose (qa)", [](HybridService& s) { s.kid = "s-qa-1"; } },
        { "a legacy signature in the hybrid answer", [](HybridService& s) { s.legacy_sig_in_hybrid = true; } },
        { "a hybrid bind refused (503 hybrid_unavailable)", [](HybridService& s) { s.hybrid_bind_status = 503; } },
    };
    for (const Case& c : cases) {
        const fs::path root = fresh_root();
        HybridService svc;
        c.set(svc);
        const tr::DriverConfig cfg = cfg_for(root, &svc);
        const tr::detail::ChainOutcome r = tr::detail::ensure_launch_chain(cfg, AID, "C:\\Games\\g", "g.exe", "rev1");
        check(std::string(c.what) + ": the legacy chain still succeeds", r.ok && fs::exists(tr::detail::credential_path(root)));
        check(std::string(c.what) + ": no hybrid credential or ticket is written",
            !fs::exists(tr::detail::credential_h1_path(root)) && !fs::exists(tr::detail::ticket_h1_path(root, AID)));
    }
    {
        const fs::path root = fresh_root();
        HybridService svc;
        svc.ticket_aid = std::string(32, 'b');
        const tr::DriverConfig cfg = cfg_for(root, &svc);
        check("a hybrid ticket for another assignment is refused",
            !tr::detail::ensure_hybrid_chain(cfg, AID, EVID, GAME, MACHINE, "C:\\g", "g.exe", "r") &&
            fs::exists(tr::detail::credential_h1_path(root)) && !fs::exists(tr::detail::ticket_h1_path(root, AID)));
        HybridService svc2;
        svc2.hybrid_ticket_status = 401;
        const fs::path root2 = fresh_root();
        const tr::DriverConfig cfg2 = cfg_for(root2, &svc2);
        check("a refused hybrid ticket writes no ticket",
            !tr::detail::ensure_hybrid_chain(cfg2, AID, EVID, GAME, MACHINE, "C:\\g", "g.exe", "r") && !fs::exists(tr::detail::ticket_h1_path(root2, AID)));
    }
    {
        // A Service with no hybrid forms (the ML-DSA key unavailable here, or a
        // harness): nothing is asked, nothing written, the legacy chain stands.
        const fs::path root = fresh_root();
        HybridService svc;
        svc.hybrid_capable = false;
        const tr::DriverConfig cfg = cfg_for(root, &svc);
        const tr::detail::ChainOutcome r = tr::detail::ensure_launch_chain(cfg, AID, "C:\\g", "g.exe", "r");
        check("the ML-DSA key unavailable: the legacy chain succeeds, no hybrid call, nothing hybrid written",
            r.ok && svc.calls.size() == 2 && !fs::exists(tr::detail::credential_h1_path(root)));
        PlainService plain;
        const tr::DriverConfig cfg2 = cfg_for(fresh_root(), &plain);
        check("the default Service makes no hybrid request",
            !tr::detail::ensure_hybrid_chain(cfg2, AID, EVID, GAME, MACHINE, "C:\\g", "g.exe", "r") && plain.hybrid_posts == 0);
    }

    // ---- THE BACK-OFF (the orchestrator's note): a refused chain is not asked
    //      for again for a day per assignment; offline sets none; success clears.
    {
        const fs::path root = fresh_root();
        HybridService svc;
        svc.hybrid_bind_status = 503; // hybrid_unavailable: what production answers today
        std::int64_t now = 1796400000;
        tr::DriverConfig cfg = cfg_for(root, &svc);
        cfg.now = [&now] { return now; };
        auto hybrid_posts = [&] { return svc.hybrid_binds; };
        check("a refused hybrid chain makes its request", !tr::detail::ensure_hybrid_chain(cfg, AID, EVID, GAME, MACHINE, "C:\\g", "g.exe", "r") &&
            hybrid_posts() == 1 && fs::exists(tr::detail::hybrid_backoff_path(root, AID)));
        now += 3600;
        check("...and is NOT asked again within the day (no per-launch request)",
            !tr::detail::ensure_hybrid_chain(cfg, AID, EVID, GAME, MACHINE, "C:\\g", "g.exe", "r") && hybrid_posts() == 1);
        check("...nor through the whole launch chain (the legacy chain still runs)",
            tr::detail::ensure_launch_chain(cfg, AID, "C:\\g", "g.exe", "r").ok && hybrid_posts() == 1);
        now += 24 * 3600;
        check("...a day later it is asked again", !tr::detail::ensure_hybrid_chain(cfg, AID, EVID, GAME, MACHINE, "C:\\g", "g.exe", "r") &&
            hybrid_posts() == 2);
        svc.hybrid_bind_status = 201;
        now += 24 * 3600 + 1;
        check("...and once the service issues it, it is written and the back-off is cleared",
            tr::detail::ensure_hybrid_chain(cfg, AID, EVID, GAME, MACHINE, "C:\\g", "g.exe", "r") &&
            fs::exists(tr::detail::credential_h1_path(root)) && !fs::exists(tr::detail::hybrid_backoff_path(root, AID)));
        HybridService off;
        off.hybrid_bind_status = 0; // no answer at all
        const fs::path root2 = fresh_root();
        tr::DriverConfig cfg2 = cfg_for(root2, &off);
        check("no answer (offline) sets no back-off", !tr::detail::ensure_hybrid_chain(cfg2, AID, EVID, GAME, MACHINE, "C:\\g", "g.exe", "r") &&
            !fs::exists(tr::detail::hybrid_backoff_path(root2, AID)));
        // Only a DEFINITIVE "not offered" backs off; a transient failure is
        // retried at the next pass as before.
        for (const unsigned long transient : { 500ul, 502ul, 429ul, 401ul }) {
            HybridService t;
            t.hybrid_bind_status = transient;   // 401 = clock_skew
            const fs::path rt = fresh_root();
            tr::DriverConfig ct = cfg_for(rt, &t);
            check("a transient " + std::to_string(transient) + " sets no back-off (asked again at the next pass)",
                !tr::detail::ensure_hybrid_chain(ct, AID, EVID, GAME, MACHINE, "C:\\g", "g.exe", "r") &&
                !fs::exists(tr::detail::hybrid_backoff_path(rt, AID)) &&
                !tr::detail::ensure_hybrid_chain(ct, AID, EVID, GAME, MACHINE, "C:\\g", "g.exe", "r") && t.hybrid_binds == 2);
        }
        {
            HybridService t;
            t.hybrid_ticket_status = 503;       // the ticket half not offered
            const fs::path rt = fresh_root();
            tr::DriverConfig ct = cfg_for(rt, &t);
            check("a ticket answered 503 hybrid_unavailable backs off too",
                !tr::detail::ensure_hybrid_chain(ct, AID, EVID, GAME, MACHINE, "C:\\g", "g.exe", "r") &&
                fs::exists(tr::detail::hybrid_backoff_path(rt, AID)));
        }
        {
            HybridService t;
            t.legacy_sig_in_hybrid = true;      // a success that is not a hybrid document
            const fs::path rt = fresh_root();
            tr::DriverConfig ct = cfg_for(rt, &t);
            check("a success that is not a hybrid document (a service that does not speak it) backs off",
                !tr::detail::ensure_hybrid_chain(ct, AID, EVID, GAME, MACHINE, "C:\\g", "g.exe", "r") &&
                fs::exists(tr::detail::hybrid_backoff_path(rt, AID)));
        }
        HybridService nokey;
        nokey.hybrid_capable = false;
        const fs::path root3 = fresh_root();
        tr::DriverConfig cfg3 = cfg_for(root3, &nokey);
        check("no ML-DSA key: no request and no back-off", !tr::detail::ensure_hybrid_chain(cfg3, AID, EVID, GAME, MACHINE, "C:\\g", "g.exe", "r") &&
            nokey.calls.empty() && !fs::exists(tr::detail::hybrid_backoff_path(root3, AID)));
    }

    fs::remove_all(base, ec);
    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
