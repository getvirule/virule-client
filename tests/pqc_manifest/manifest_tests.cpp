// SIGNED RELEASE MANIFESTS (shared/manifest_signature.hpp; post-quantum spec
// section 7 and W5; owner brief 2026-12-03 item 10). Every case runs the
// Client's own verifier over a manifest signed exactly as the release
// engines sign one (the hybrid token over the rebuilt message), with TEST
// keys in a test table:
//   valid Admin and Client manifests; unsigned; every signed field tampered;
//   a key of another purpose; an unknown key; one component signature wrong;
//   a lower serial refused; an equal serial accepted only for the identical
//   message; an AUTHORIZED rollback (a higher serial naming an older version
//   and its withdrawn list) accepted, and the manifest it replaced refused
//   when replayed; the serial grammar; the per-kind floor; the production
//   table carrying no test key.
// No network, no client process; the floor files live in a temp directory.

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "client/admin_version.hpp"
#include "shared/manifest_signature.hpp"
#include "../common/pqc_test_keys.hpp"

namespace ms = vclient::manifest_signature;
namespace pqc = virule::core::pqc;
namespace fs = std::filesystem;

static int g_pass = 0, g_fail = 0;
static void check(const std::string& name, bool ok) {
    if (ok) { ++g_pass; std::printf("ok   %s\n", name.c_str()); }
    else { ++g_fail; std::printf("FAIL %s\n", name.c_str()); }
}

static testkeys::Table g_table;

struct AdminSpec {
    std::string version = "0.1.1-alpha.90";
    std::string url = "https://github.com/getvirule/virule-overlay-releases/releases/download/v0.1.1-alpha.90/Virule-v0.1.1-alpha.90.zip";
    std::string sha256 = "de78b0f4507c6b22a31be7a2f247e43521893e8a5ec66c24d68457682270031e";
    long long size = 323300761;
    std::string minimum = "0.9.36";
    bool has_minimum = true;
    std::vector<std::string> withdrawn;
    bool has_withdrawn = false;
};

// The members as the Worker serves them (every existing member first, the
// pair appended), without the pair.
static std::string admin_members(const AdminSpec& a) {
    std::string b = "{\"version\":\"" + a.version + "\",\"channel\":\"alpha\",\"url\":\"" + a.url + "\",\"sha256\":\"" +
                    a.sha256 + "\",\"size\":" + std::to_string(a.size);
    if (a.has_minimum) b += ",\"minimumClientVersion\":\"" + a.minimum + "\"";
    if (a.has_withdrawn) {
        b += ",\"withdrawn\":[";
        for (size_t i = 0; i < a.withdrawn.size(); ++i) b += (i ? ",\"" : "\"") + a.withdrawn[i] + "\"";
        b += "]";
    }
    return b;
}

// What the signing engine signs: the message rebuilt from the parsed fields.
static std::string admin_signed_message(const AdminSpec& a, const std::string& kid, long long serial) {
    std::string minimum = a.has_minimum ? a.minimum : "";
    return ms::message(ms::Kind::Admin, kid, std::to_string(serial),
                       a.version + "|" + a.url + "|" + a.sha256 + "|" + std::to_string(a.size) + "|" + minimum + "|" +
                           ms::join_csv(a.has_withdrawn ? a.withdrawn : std::vector<std::string>{}));
}

static std::string admin_body(const AdminSpec& a, const std::string& kid, long long serial, bool sign = true,
                              const std::string& extra_after = "") {
    std::string b = admin_members(a);
    if (sign) {
        b += ",\"serial\":" + std::to_string(serial) + ",\"signature\":\"" +
             testkeys::sign(g_table.key(kid), admin_signed_message(a, kid, serial)) + "\"";
    }
    return b + extra_after + "}";
}

// The Client's own reading of a served Admin manifest (admin_install
// fetch_manifest): its withdrawn parse and the shared field reader.
static ms::Outcome check_admin(const std::string& body, const fs::path& floor) {
    const ms::AdminFields f = ms::admin_fields_as_read(body, vclient::admin_install::parse_withdrawn(body));
    return ms::check(ms::Kind::Admin, g_table.data(), g_table.size(), floor, body, ms::admin_rest(f));
}

struct ClientSpec {
    std::string version = "0.9.36";
    std::string url = "https://github.com/getvirule/virule-client/releases/download/v0.9.36/virule-client.exe";
    std::string sha256 = "AB78b0f4507c6b22a31be7a2f247e43521893e8a5ec66c24d68457682270031e";
    long long size = 4200000;
    bool has_service = true;
    std::string service_url = "https://github.com/getvirule/virule-client/releases/download/v0.9.36/ViruleService.exe";
    std::string service_sha256 = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
    long long service_size = 600000;
};

static std::string client_body(const ClientSpec& c, const std::string& kid, long long serial) {
    std::string b = "{\"version\":\"" + c.version + "\",\"url\":\"" + c.url + "\",\"sha256\":\"" + c.sha256 +
                    "\",\"size\":" + std::to_string(c.size);
    if (c.has_service) {
        b += ",\"service_url\":\"" + c.service_url + "\",\"service_sha256\":\"" + c.service_sha256 +
             "\",\"service_size\":" + std::to_string(c.service_size);
    }
    const std::string msg = ms::message(ms::Kind::Client, kid, std::to_string(serial),
        c.version + "|" + c.url + "|" + c.sha256 + "|" + std::to_string(c.size) + "|" +
        (c.has_service ? c.service_url + "|" + c.service_sha256 + "|" + std::to_string(c.service_size) : "||"));
    return b + ",\"serial\":" + std::to_string(serial) + ",\"signature\":\"" + testkeys::sign(g_table.key(kid), msg) + "\"}";
}

static ms::Outcome check_client(const std::string& body, const fs::path& floor) {
    return ms::check(ms::Kind::Client, g_table.data(), g_table.size(), floor, body, ms::client_rest(ms::client_fields_as_read(body)));
}

static std::string replace_once(std::string s, const std::string& from, const std::string& to) {
    const size_t at = s.find(from);
    if (at != std::string::npos) s.replace(at, from.size(), to);
    return s;
}

#if defined(VIRULE_TEST_HYBRID_KEYS)
static std::string read_all(const char* p) {
    std::ifstream in(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}
#endif

int main(int argc, char** argv) {
    (void)argc;
    (void)argv;
    g_table.keys.push_back(testkeys::make("s-manifest-1", pqc::Purpose::Manifest));
    g_table.keys.push_back(testkeys::make("s-manifest-2", pqc::Purpose::Manifest));
    g_table.keys.push_back(testkeys::make("s-qa-1", pqc::Purpose::Qa));
    g_table.keys.push_back(testkeys::make("s-embargo-1", pqc::Purpose::Embargo));
    g_table.build();
    const testkeys::TestKey outsider = testkeys::make("s-manifest-3", pqc::Purpose::Manifest); // NOT in the table

    const fs::path dir = fs::temp_directory_path() / ("virule-manifest-test-" + std::to_string((long long)time(nullptr)));
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    int n = 0;
    auto fresh_floor = [&] { return dir / ("floor_" + std::to_string(++n) + ".json"); };
    const long long S = 1796400000; // a serial: UTC epoch seconds

    // ---- the wire grammar (spec section 3)
    {
        ms::AdminFields f{ "1.0.0", "u", "h", "5", "0.9.0", "a,b" };
        check("admin message grammar", ms::message(ms::Kind::Admin, "s-manifest-1", "7", ms::admin_rest(f)) ==
            "virule-admin-manifest.h1|s-manifest-1|7|1.0.0|u|h|5|0.9.0|a,b");
        ms::ClientFields c{ "1.0.0", "u", "h", "5", "", "", "" };
        check("client message grammar, empty service fields stay empty",
            ms::message(ms::Kind::Client, "s-manifest-1", "7", ms::client_rest(c)) ==
            "virule-client-manifest.h1|s-manifest-1|7|1.0.0|u|h|5|||");
        check("the shared grammar agrees (launch_policy admin_manifest_message_h1)",
            ms::message(ms::Kind::Admin, "k", "7", ms::admin_rest(f)) ==
            virule::core::launch_policy::admin_manifest_message_h1("k", "7", "1.0.0", "u", "h", "5", "0.9.0", "a,b"));
        check("the shared grammar agrees (launch_policy client_manifest_message_h1)",
            ms::message(ms::Kind::Client, "k", "7", ms::client_rest(c)) ==
            virule::core::launch_policy::client_manifest_message_h1("k", "7", "1.0.0", "u", "h", "5", "", "", ""));
    }

    // ---- a valid Admin manifest: accepted, the floor recorded
    {
        AdminSpec a;
        const fs::path floor = fresh_floor();
        const ms::Outcome o = check_admin(admin_body(a, "s-manifest-1", S), floor);
        check("a valid signed Admin manifest is accepted", o.accepted && o.serial == S && o.kid == "s-manifest-1");
        const ms::Highest h = ms::load_highest(floor);
        check("its serial becomes the floor, with the message digest", h.present && h.serial == S && h.message_sha256.size() == 64);
        check("the same manifest again (equal serial, identical message) is accepted", check_admin(admin_body(a, "s-manifest-1", S), floor).accepted);
        AdminSpec b = a;
        b.version = "0.1.1-alpha.91";
        check("a higher serial is accepted", check_admin(admin_body(b, "s-manifest-1", S + 10), floor).accepted &&
            ms::load_highest(floor).serial == S + 10);
        check("a lower serial is refused", !check_admin(admin_body(a, "s-manifest-1", S + 5), floor).accepted);
        AdminSpec c = b;
        c.sha256 = "00" + b.sha256.substr(2);
        const ms::Outcome eq = check_admin(admin_body(c, "s-manifest-1", S + 10), floor);
        check("an equal serial over a DIFFERENT message is refused", !eq.accepted && eq.why.find("different") != std::string::npos);
        check("a refusal never lowers or changes the floor", ms::load_highest(floor).serial == S + 10);
        check("another manifest key of the table is accepted", check_admin(admin_body(b, "s-manifest-2", S + 20), floor).accepted);
    }

    // ---- unsigned and malformed pairs
    {
        AdminSpec a;
        const fs::path floor = fresh_floor();
        const ms::Outcome u = check_admin(admin_body(a, "s-manifest-1", S, false), floor);
        check("an unsigned manifest (today's shape) is refused", !u.accepted && u.why == "manifest is unsigned");
        check("...and records nothing", !fs::exists(floor));
        const std::string good = admin_body(a, "s-manifest-1", S);
        check("a signature without a serial is refused",
            !check_admin(replace_once(good, "\"serial\":" + std::to_string(S) + ",", ""), floor).accepted);
        check("a serial without a signature is refused",
            !check_admin(admin_members(a) + ",\"serial\":" + std::to_string(S) + "}", floor).accepted);
        check("a leading-zero serial is refused",
            !check_admin(replace_once(good, "\"serial\":", "\"serial\":0"), floor).accepted);
        check("a fractional serial is refused",
            !check_admin(replace_once(good, "\"serial\":" + std::to_string(S), "\"serial\":" + std::to_string(S) + ".5"), floor).accepted);
        check("a 19-digit serial is refused", !check_admin(admin_body(a, "s-manifest-1", 1000000000000000000LL), floor).accepted);
        check("a serial of 0 is refused", [&] { std::string d; long long v = 0; return !ms::read_serial("{\"serial\":0}", d, v); }());
        check("a legacy 128-hex signature is not a manifest signature",
            !check_admin(admin_members(a) + ",\"serial\":" + std::to_string(S) + ",\"signature\":\"" + std::string(128, 'a') + "\"}", floor).accepted);
        check("a token with a damaged grammar is refused",
            !check_admin(replace_once(good, "\"signature\":\"vh1.", "\"signature\":\"vh1.x"), floor).accepted);
        check("nothing was recorded by any refusal", !fs::exists(floor));
    }

    // ---- every signed field tampered after signing
    {
        AdminSpec a;
        a.has_withdrawn = true;
        a.withdrawn = { "0.1.1-alpha.92" };
        const std::string good = admin_body(a, "s-manifest-1", S);
        check("the withdrawn manifest verifies untampered", check_admin(good, fresh_floor()).accepted);
        struct T { const char* what; std::string from, to; };
        const T cases[] = {
            { "version", "\"version\":\"0.1.1-alpha.90\"", "\"version\":\"0.1.1-alpha.99\"" },
            { "url", "Virule-v0.1.1-alpha.90.zip", "Virule-v0.1.1-alpha.66.zip" },
            { "sha256", "\"sha256\":\"de78", "\"sha256\":\"ee78" },
            { "sha256 case", "\"sha256\":\"de78", "\"sha256\":\"DE78" },
            { "size", "\"size\":323300761", "\"size\":323300762" },
            { "minimumClientVersion", "\"minimumClientVersion\":\"0.9.36\"", "\"minimumClientVersion\":\"0.2.0\"" },
            { "withdrawn", "\"withdrawn\":[\"0.1.1-alpha.92\"]", "\"withdrawn\":[\"0.1.1-alpha.91\"]" },
            { "withdrawn removed", ",\"withdrawn\":[\"0.1.1-alpha.92\"]", "" },
            { "serial", "\"serial\":" + std::to_string(S), "\"serial\":" + std::to_string(S + 1) },
            { "kid", "vh1.s-manifest-1.", "vh1.s-manifest-2." },
        };
        for (const T& t : cases) {
            const std::string bad = replace_once(good, t.from, t.to);
            check(std::string("a tampered ") + t.what + " is refused", bad != good && !check_admin(bad, fresh_floor()).accepted);
        }
        // A first-match scanner reads the FIRST occurrence: a member inserted
        // ahead of the signed one changes what is read, so it fails too.
        check("a duplicate version inserted ahead is refused",
            !check_admin(replace_once(good, "{\"version\"", "{\"version\":\"9.9.9\",\"x\":\"\",\"version\""), fresh_floor()).accepted);
        check("members appended after the pair (the check-in's ack/seen) are harmless",
            check_admin(admin_body(a, "s-manifest-1", S, true, ",\"ack\":[],\"seen\":true"), fresh_floor()).accepted);
        check("the unsigned `channel` member may differ", check_admin(replace_once(good, "\"alpha\"", "\"beta\""), fresh_floor()).accepted);
    }

    // ---- wrong keys
    {
        AdminSpec a;
        const std::string msg1 = admin_signed_message(a, "s-qa-1", S);
        const std::string body_qa = admin_members(a) + ",\"serial\":" + std::to_string(S) + ",\"signature\":\"" +
                                    testkeys::sign(g_table.key("s-qa-1"), msg1) + "\"}";
        const ms::Outcome q = check_admin(body_qa, fresh_floor());
        check("a key of another purpose (qa) is refused", !q.accepted && q.why.find("wrong_purpose") != std::string::npos);
        const std::string msg2 = admin_signed_message(a, "s-embargo-1", S);
        check("a key of another purpose (embargo) is refused",
            !check_admin(admin_members(a) + ",\"serial\":" + std::to_string(S) + ",\"signature\":\"" +
                         testkeys::sign(g_table.key("s-embargo-1"), msg2) + "\"}", fresh_floor()).accepted);
        const std::string msg3 = admin_signed_message(a, "s-manifest-3", S);
        const ms::Outcome u = check_admin(admin_members(a) + ",\"serial\":" + std::to_string(S) + ",\"signature\":\"" +
                                          testkeys::sign(outsider, msg3) + "\"}", fresh_floor());
        check("a key not in this build's table is refused", !u.accepted && u.why.find("unknown_key") != std::string::npos);
        const std::string msg4 = admin_signed_message(a, "s-manifest-1", S);
        const ms::Outcome mix = check_admin(admin_members(a) + ",\"serial\":" + std::to_string(S) + ",\"signature\":\"" +
            testkeys::sign_mixed(g_table.key("s-manifest-1"), g_table.key("s-manifest-2"), msg4) + "\"}", fresh_floor());
        check("a valid Ed25519 half with another key's ML-DSA half is refused (both required)",
            !mix.accepted && mix.why.find("mldsa_invalid") != std::string::npos);
        const ms::Outcome mix2 = check_admin(admin_members(a) + ",\"serial\":" + std::to_string(S) + ",\"signature\":\"" +
            testkeys::sign_mixed(g_table.key("s-manifest-2"), g_table.key("s-manifest-1"), msg4) + "\"}", fresh_floor());
        check("a valid ML-DSA half with another key's Ed25519 half is refused (both required)", !mix2.accepted);
    }

    // ---- THE AUTHORIZED ROLLBACK (owner ruling 2026-11-13; spec section 7)
    {
        const fs::path floor = fresh_floor();
        AdminSpec forward;
        forward.version = "0.1.1-alpha.92";
        forward.url = "https://github.com/getvirule/virule-overlay-releases/releases/download/v0.1.1-alpha.92/Virule-v0.1.1-alpha.92.zip";
        const std::string fwd = admin_body(forward, "s-manifest-1", S);
        check("the forward release is accepted", check_admin(fwd, floor).accepted);
        AdminSpec back;
        back.version = "0.1.1-alpha.91";
        back.url = "https://github.com/getvirule/virule-overlay-releases/releases/download/v0.1.1-alpha.91/Virule-v0.1.1-alpha.91.zip";
        back.has_withdrawn = true;
        back.withdrawn = { "0.1.1-alpha.92" };
        const std::string rb = admin_body(back, "s-manifest-1", S + 3600);
        const ms::Outcome r = check_admin(rb, floor);
        check("the operator rollback (higher serial, older version, withdrawn) is accepted", r.accepted && r.serial == S + 3600);
        check("...and its withdrawn list is the one the update rule reads",
            vclient::admin_install::update_wanted(back.version, "0.1.1-alpha.92", vclient::admin_install::parse_withdrawn(rb)));
        check("replaying the pre-rollback manifest is refused (downgrade of the decision)", !check_admin(fwd, floor).accepted);
        AdminSpec again = forward;
        again.version = "0.1.1-alpha.93";
        check("a later forward release (higher serial) supersedes the rollback", check_admin(admin_body(again, "s-manifest-1", S + 7200), floor).accepted);
        check("replaying the rollback after it is refused", !check_admin(rb, floor).accepted);
        AdminSpec unsigned_rb = back;
        check("an UNSIGNED rollback is refused (only an authorized one passes)",
            !check_admin(admin_body(unsigned_rb, "s-manifest-1", S + 9000, false), fresh_floor()).accepted);
    }

    // ---- an unreadable withdrawn list (the Client withdraws nothing) cannot verify a signer's list
    {
        AdminSpec a;
        a.has_withdrawn = true;
        a.withdrawn = { "not a version" };
        const std::string m = admin_signed_message(a, "s-manifest-1", S);
        const std::string body = admin_members(a) + ",\"serial\":" + std::to_string(S) + ",\"signature\":\"" +
                                 testkeys::sign(g_table.key("s-manifest-1"), m) + "\"}";
        check("a withdrawn list the Client cannot read exactly is refused, not silently ignored",
            !check_admin(body, fresh_floor()).accepted);
    }

    // ---- the Client manifest (self-update path)
    {
        const fs::path floor = fresh_floor();
        ClientSpec c;
        const std::string good = client_body(c, "s-manifest-1", S);
        check("a valid signed Client manifest (with service fields) is accepted", check_client(good, floor).accepted);
        ClientSpec ns = c;
        ns.has_service = false;
        check("a Client manifest without service fields is accepted (empty fields)",
            check_client(client_body(ns, "s-manifest-1", S + 1), floor).accepted);
        check("a tampered service_url is refused",
            !check_client(replace_once(good, "/ViruleService.exe", "/Evil.exe"), fresh_floor()).accepted);
        check("a tampered service_sha256 is refused",
            !check_client(replace_once(good, "\"service_sha256\":\"1122", "\"service_sha256\":\"2122"), fresh_floor()).accepted);
        check("a tampered service_size is refused",
            !check_client(replace_once(good, "\"service_size\":600000", "\"service_size\":600001"), fresh_floor()).accepted);
        check("an added service artifact is refused",
            !check_client(replace_once(client_body(ns, "s-manifest-1", S), ",\"serial\"",
                ",\"service_url\":\"https://x/y.exe\",\"service_sha256\":\"" + std::string(64, 'a') + "\",\"service_size\":5,\"serial\""), fresh_floor()).accepted);
        check("a lower Client serial is refused", !check_client(good, floor).accepted);
    }

    // ---- the floors are per kind
    {
        const fs::path admin_floor = fresh_floor();
        const fs::path client_floor = fresh_floor();
        AdminSpec a;
        ClientSpec c;
        check("an Admin serial does not move the Client floor",
            check_admin(admin_body(a, "s-manifest-1", S + 100), admin_floor).accepted &&
            check_client(client_body(c, "s-manifest-1", S), client_floor).accepted);
        const std::wstring an = ms::serial_file(ms::Kind::Admin).filename().wstring();
        const std::wstring cn = ms::serial_file(ms::Kind::Client).filename().wstring();
        check("each kind has its own floor file", an != cn && !an.empty());
#if defined(VIRULE_ENV_STAGING)
        check("a staging build's floor files are staging-named", an.find(L".staging.") != std::wstring::npos);
#else
        check("a production build's floor files are not staging-named", an.find(L".staging.") == std::wstring::npos);
#endif
    }

    // ---- the floor file
    {
        const fs::path floor = fresh_floor();
        { std::ofstream o(floor, std::ios::binary); o << "garbage"; }
        check("an unreadable floor is no floor", !ms::load_highest(floor).present);
        check("the floor saves and reads back", ms::save_highest(floor, S, std::string(64, 'a')) &&
            ms::load_highest(floor).serial == S && ms::load_highest(floor).message_sha256 == std::string(64, 'a'));
        check("judge: lower", ms::judge(ms::load_highest(floor), S - 1, std::string(64, 'a')) == ms::SerialVerdict::Lower);
        check("judge: equal same", ms::judge(ms::load_highest(floor), S, std::string(64, 'a')) == ms::SerialVerdict::AcceptSame);
        check("judge: equal different", ms::judge(ms::load_highest(floor), S, std::string(64, 'b')) == ms::SerialVerdict::EqualDifferent);
        check("judge: higher", ms::judge(ms::load_highest(floor), S + 1, std::string(64, 'b')) == ms::SerialVerdict::Accept);
    }

    // ---- this build's own table carries no test key and the right manifest key
#if !defined(VIRULE_TEST_HYBRID_KEYS)
    {
        bool any_manifest = false, test_kid = false;
        for (const auto& e : pqc::kViruleHybridKeys) {
            if (e.purpose == pqc::Purpose::Manifest) any_manifest = true;
            for (const auto& k : g_table.keys) if (k.ed_hex == e.ed25519_public_hex) test_kid = true;
        }
        check("this build's table has a manifest key", any_manifest);
        check("no test key is in this build's table", !test_kid);
#if defined(VIRULE_ENV_STAGING)
        check("a staging build carries only staging kids", std::string(pqc::kViruleHybridKeys[0].kid).rfind("s-", 0) == 0);
#else
        check("a production build carries only production kids", std::string(pqc::kViruleHybridKeys[0].kid).rfind("p-", 0) == 0);
#endif
        AdminSpec a;
        check("a test-signed manifest is refused by this build's own table (accept_manifest)",
            !ms::accept_manifest(ms::Kind::Admin, fresh_floor(), admin_body(a, "s-manifest-1", S),
                                 ms::admin_rest(ms::admin_fields_as_read(admin_body(a, "s-manifest-1", S), {}))).accepted);
    }
#endif

#if defined(VIRULE_TEST_HYBRID_KEYS)
    // ---- THE PQC TEST FLAVOR, end to end with the release engines' signer:
    //      argv[1] / argv[2] are an Admin and a Client manifest with loopback
    //      urls signed by v2_mvp/helpers/hybrid_sign.mjs with the throwaway
    //      test key (--key/--registry/--test-urls loopback); this build's
    //      table (shared/hybrid_table.hpp) is that key's.
    {
        check("the test flavor's table is the generated TEST table",
            vclient::hybrid_table::kTestKeys && std::string(vclient::hybrid_table::data()[0].kid) == "s-manifest-9001");
        const std::string admin = argc > 1 ? read_all(argv[1]) : std::string();
        const std::string client = argc > 2 ? read_all(argv[2]) : std::string();
        const fs::path fa = fresh_floor(), fc = fresh_floor();
        const auto admin_rest_of = [](const std::string& b) {
            return ms::admin_rest(ms::admin_fields_as_read(b, vclient::admin_install::parse_withdrawn(b)));
        };
        check("an Admin manifest signed by hybrid_sign.mjs (test key, loopback url) is accepted by accept_manifest",
            !admin.empty() && ms::accept_manifest(ms::Kind::Admin, fa, admin, admin_rest_of(admin)).accepted);
        check("a Client manifest signed by hybrid_sign.mjs (test key, loopback url) is accepted",
            !client.empty() && ms::accept_manifest(ms::Kind::Client, fc, client, ms::client_rest(ms::client_fields_as_read(client))).accepted);
        const std::string tampered = replace_once(admin, "\"size\":", "\"size\":1");
        check("...and the same manifest tampered is refused", tampered != admin &&
            !ms::accept_manifest(ms::Kind::Admin, fresh_floor(), tampered, admin_rest_of(tampered)).accepted);
        // rollback_pullback_test A3's tamper: the signed list made unreadable.
        const std::string list_broken = replace_once(admin, "\"withdrawn\":[\"0.1.1-alpha.10\"]", "\"withdrawn\":[2]");
        const ms::Outcome lb = ms::accept_manifest(ms::Kind::Admin, fresh_floor(), list_broken, admin_rest_of(list_broken));
        check("...and the same manifest with its signed withdrawn list made unreadable is refused, as a signature failure",
            list_broken != admin && !lb.accepted && lb.why.find("manifest signature refused") == 0);
        check("...and replaying it under its own floor at a lower serial is refused",
            ms::save_highest(fa, ms::read_pair(admin).serial + 10, std::string(64, 'a')) &&
            !ms::accept_manifest(ms::Kind::Admin, fa, admin, admin_rest_of(admin)).accepted);
    }
#endif

    fs::remove_all(dir, ec);
    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
