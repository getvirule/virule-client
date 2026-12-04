// THIS MACHINE'S POST-QUANTUM IDENTITIES, as the Client makes and uses them,
// with the REAL files, DPAPI and OpenSSL in a sandboxed LOCALAPPDATA:
//   - the ML-DSA-65 sidecar (shared/machine_pq.hpp over the vendored
//     virule/core/pqc/machine_pq_identity.hpp; post-quantum spec section 4):
//     made only for a usable dev_machine.cred, never touching that file;
//     reused; a sidecar for another key or a malformed one set aside (never
//     deleted) and replaced; a DPAPI failure NEVER a reason to regenerate;
//   - the hybrid proof (W1) and the one-time rollover enrollment (W4): both
//     signatures verified here with OpenSSL over the spec's exact messages;
//   - the ML-DSA-65 DPoP device key and proof (client/account.hpp,
//     shared/account_store.hpp; spec section 10, RFC 9449 + RFC 9964): the
//     sidecar device file, the session's algorithm marker, the proof's JOSE
//     shape, verified here with OpenSSL; the EdDSA proof of an existing
//     session unchanged.
// Starts no client and makes no network call.

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "client/account.hpp"
#include "shared/machine_identity.hpp"
#include "shared/machine_pq.hpp"
#include "shared/qa_service.hpp"
#include "virule/core/pqc/hybrid_proof.hpp"

namespace fs = std::filesystem;
namespace pqc = virule::core::pqc;
namespace dmp = virule::core::dev_machine::proof;
namespace mpq = vclient::machine_pq;
namespace store = vclient::account_store;
namespace acct = vclient::account;

static int g_pass = 0, g_fail = 0;
static void check(const std::string& name, bool ok) {
    if (ok) { ++g_pass; std::printf("ok   %s\n", name.c_str()); }
    else { ++g_fail; std::printf("FAIL %s\n", name.c_str()); }
}

static std::string read_file(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

static void write_file(const fs::path& p, const std::string& s) {
    std::ofstream o(p, std::ios::binary | std::ios::trunc);
    o << s;
}

static std::string field(const std::string& json, const char* name) {
    std::string v;
    (void)vclient::json_scan::find_string_in(json, 0, json.size(), name, v);
    return v;
}

static bool hex_bytes(const std::string& hex, std::vector<unsigned char>& out, size_t n) {
    return pqc::hex_decode(hex, out, n);
}

static int count_aside(const fs::path& dir) {
    int n = 0;
    std::error_code ec;
    for (const auto& e : fs::directory_iterator(dir, ec)) {
        if (e.path().filename().wstring().rfind(L"dev_machine_pq.cred.unusable-", 0) == 0) ++n;
    }
    return n;
}

// Split a compact JWS.
static bool jws(const std::string& t, std::string& h, std::string& p, std::string& s) {
    const size_t a = t.find('.');
    if (a == std::string::npos) return false;
    const size_t b = t.find('.', a + 1);
    if (b == std::string::npos || t.find('.', b + 1) != std::string::npos) return false;
    h = t.substr(0, a);
    p = t.substr(a + 1, b - a - 1);
    s = t.substr(b + 1);
    return true;
}

static std::string b64url_text(const std::string& part) {
    std::vector<unsigned char> v;
    if (!pqc::b64url::decode(part, v)) return "";
    return std::string(v.begin(), v.end());
}

int main() {
    // ---- the sandbox: every path resolves under it
    const fs::path root = fs::temp_directory_path() / ("virule-identity-test-" + std::to_string((long long)time(nullptr)));
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);
    SetEnvironmentVariableW(L"LOCALAPPDATA", root.wstring().c_str());
    const fs::path sec = mpq::security_dir();
    check("the sandbox resolves the security directory", sec == root / L"VIRULE" / L"security");
    const fs::path sidecar = sec / L"dev_machine_pq.cred";
    const fs::path cred = sec / L"dev_machine.cred";

    // ================================================== the sidecar
    {
        std::string fpr;
        check("no dev_machine.cred: no sidecar is made, and no credential either",
            mpq::ensure_sidecar(&fpr) == mpq::Status::NoIdentity && !fs::exists(sidecar) && !fs::exists(cred));
        mpq::Signed s;
        check("no dev_machine.cred: nothing is signed",
            mpq::sign_with_proof([](const std::string&) { return std::string("m"); }, s) == mpq::Status::NoIdentity);
    }
    bool created = false;
    check("the machine identity is created (the existing path)", vclient::machine_identity::ensure(created) && created);
    const std::string cred_bytes = read_file(cred);
    const std::string ed_pub = vclient::machine_identity::public_key_hex();
    const std::string install_id = vclient::machine_identity::install_id();
    std::string fpr1;
    {
        std::string ed;
        check("the sidecar is made for the usable credential", mpq::ensure_sidecar(&fpr1, &ed) == mpq::Status::Ok &&
            fs::exists(sidecar) && ed == ed_pub && fpr1.size() == 64);
        const std::string t = read_file(sidecar);
        check("its format: version 1, the Ed25519 key it belongs to, the ML-DSA public key, the DPAPI blob",
            t.rfind("{\"version\":1,\"ed25519_public_key\":\"" + ed_pub + "\",\"mldsa65_public_key\":\"", 0) == 0 &&
            field(t, "mldsa65_public_key").size() == 2603 && !field(t, "mldsa65_private_blob").empty());
        std::vector<unsigned char> pub;
        check("the fingerprint is the SHA-256 of the raw 1952-byte public key",
            pqc::b64url::decode(field(t, "mldsa65_public_key"), pub, 1952) && pqc::mldsa65_fingerprint(pub) == fpr1);
        check("dev_machine.cred is untouched", read_file(cred) == cred_bytes);
        check("no plaintext seed is in the file (the blob is DPAPI)", t.find(install_id) == std::string::npos);
        const std::string before = t;
        std::string fpr_again;
        check("ensure again: the same key, the file unchanged",
            mpq::ensure_sidecar(&fpr_again) == mpq::Status::Ok && fpr_again == fpr1 && read_file(sidecar) == before);
        pqc::machine::Identity id;
        check("the shared loader (the wrapper's entry point) opens it",
            pqc::machine::load(sec, ed_pub, install_id, id) == pqc::machine::LoadResult::Ok && id.fingerprint == fpr1);
        pqc::machine::Identity wrong;
        check("...only with the owning credential's install id (DPAPI entropy)",
            pqc::machine::load(sec, ed_pub, std::string(32, '0'), wrong) == pqc::machine::LoadResult::UnprotectFailed);
    }

    // ================================================== the hybrid proof (W1)
    {
        mpq::Signed s;
        std::string built_for;
        const mpq::Status st = mpq::sign_with_proof([&](const std::string& key) {
            built_for = key;
            return "virule-developer-custody.v1|api.example.dev|" + std::string(32, 'd') + "|" + key + "|2026-12-03T12:00:00Z";
        }, s);
        check("a hybrid proof is made", st == mpq::Status::Ok && built_for == ed_pub && s.public_key_hex == ed_pub && s.fingerprint == fpr1);
        unsigned char pk[32];
        unsigned char sig[64];
        dmp::detail::hex_to_bytes(ed_pub, pk, 32);
        dmp::detail::hex_to_bytes(s.legacy_signature, sig, 64);
        check("the legacy signature verifies over the legacy message (unchanged proof)",
            dmp::detail::verify_detached(pk, reinterpret_cast<const unsigned char*>(s.legacy_message.data()), s.legacy_message.size(), sig));
        const std::string m = s.hybrid_member;
        check("the member is W1's shape", m.rfind("\"hybrid_proof\":{\"mldsa65_public_key\":\"", 0) == 0 &&
            m.find("\",\"ed25519_signature\":\"") != std::string::npos && m.find("\",\"mldsa65_signature\":\"") != std::string::npos);
        const std::string hm = "virule-dev-hybrid.h1|" + fpr1 + "|" + s.legacy_message;
        std::vector<unsigned char> mlpub, mlsig, edsig, edpub;
        const bool parsed = pqc::b64url::decode(field(m, "mldsa65_public_key"), mlpub, 1952) &&
                            pqc::b64url::decode(field(m, "mldsa65_signature"), mlsig, 3309) &&
                            hex_bytes(field(m, "ed25519_signature"), edsig, 64) && hex_bytes(ed_pub, edpub, 32);
        const auto* hmp = reinterpret_cast<const unsigned char*>(hm.data());
        check("its Ed25519 signature verifies (OpenSSL) over virule-dev-hybrid.h1|<fpr>|<legacy message>",
            parsed && pqc::ed25519_verify(edpub.data(), 32, hmp, hm.size(), edsig.data(), 64));
        check("its ML-DSA-65 signature verifies (OpenSSL) over the same bytes",
            parsed && pqc::mldsa65_verify(mlpub.data(), mlpub.size(), hmp, hm.size(), mlsig.data(), mlsig.size()));
        check("the ML-DSA key it carries is the sidecar's", parsed && pqc::mldsa65_fingerprint(mlpub) == fpr1);
        const std::string other = "virule-dev-hybrid.h1|" + fpr1 + "|" + s.legacy_message + "x";
        check("...and not over any other message",
            parsed && !pqc::mldsa65_verify(mlpub.data(), mlpub.size(), reinterpret_cast<const unsigned char*>(other.data()), other.size(),
                                          mlsig.data(), mlsig.size()));
    }

    // ================================================== the rollover enrollment (W4)
    {
        mpq::Rollover r;
        check("the rollover enrollment is signed", mpq::sign_rollover("api.example.dev", "2026-12-03T12:00:00Z", r) == mpq::Status::Ok &&
            r.public_key_hex == ed_pub && r.fingerprint == fpr1);
        const std::string msg = "virule-machine-rollover.h1|api.example.dev|" + ed_pub + "|" + fpr1 + "|2026-12-03T12:00:00Z|tester";
        std::vector<unsigned char> mlpub, mlsig, edsig, edpub;
        const bool parsed = pqc::b64url::decode(r.mldsa65_public_key, mlpub, 1952) && pqc::b64url::decode(r.mldsa65_signature, mlsig, 3309) &&
                            hex_bytes(r.ed25519_signature, edsig, 64) && hex_bytes(ed_pub, edpub, 32);
        const auto* mp = reinterpret_cast<const unsigned char*>(msg.data());
        check("the old key signs the spec's enrollment message",
            parsed && pqc::ed25519_verify(edpub.data(), 32, mp, msg.size(), edsig.data(), 64));
        check("the new key signs the same message", parsed && pqc::mldsa65_verify(mlpub.data(), 1952, mp, msg.size(), mlsig.data(), 3309));
    }

    // ================================================== the sidecar's failure rules
    {
        const std::string good = read_file(sidecar);
        // DPAPI refuses (a well-formed sidecar for THIS key whose blob does not open).
        std::string bad = good;
        const std::string blob = field(good, "mldsa65_private_blob");
        bad.replace(bad.find(blob), blob.size(), "QUJDRA==");
        write_file(sidecar, bad);
        std::string fpr;
        check("a DPAPI failure is Unavailable", mpq::ensure_sidecar(&fpr) == mpq::Status::Unavailable);
        check("...and NEVER a reason to regenerate (file untouched, nothing set aside)",
            read_file(sidecar) == bad && count_aside(sec) == 0);
        mpq::Signed s;
        check("a request that exists ONLY for a hybrid document is skipped (strict sign_with_proof)",
            mpq::sign_with_proof([](const std::string&) { return std::string("m"); }, s) == mpq::Status::Unavailable &&
            s.hybrid_member.empty() && s.legacy_signature.empty());
        mpq::Rollover ro;
        check("...the rollover too", mpq::sign_rollover("h", "t", ro) == mpq::Status::Unavailable);
        mpq::Signed o;
        check("a request that exists today goes with its legacy proof alone (sign_with_optional_proof)",
            mpq::sign_with_optional_proof([](const std::string& key) { return "m|" + key; }, o) == mpq::Status::Ok &&
            o.hybrid_member.empty() && o.fingerprint.empty() && o.public_key_hex == ed_pub && o.legacy_message == "m|" + ed_pub);
        {
            unsigned char pk[32], sg[64];
            dmp::detail::hex_to_bytes(ed_pub, pk, 32);
            check("...a valid legacy signature (never a new failure)", dmp::detail::hex_to_bytes(o.legacy_signature, sg, 64) &&
                dmp::detail::verify_detached(pk, reinterpret_cast<const unsigned char*>(o.legacy_message.data()), o.legacy_message.size(), sg));
        }
        std::string rpub, rsig, rmember, rerr;
        const std::string redeem = "virule-qa-redeem.v2|" + std::string(32, 'T') + "|2026-12-03T12:00:00Z";
        check("the QA redemption without the sidecar: today's legacy proof, no hybrid member",
            vclient::qa_service::redeem_proof(redeem, rpub, rsig, rmember, rerr) && rpub == ed_pub && rsig.size() == 128 && rmember.empty());
        check("...and today's exact body bytes",
            vclient::qa_service::redeem_body(std::string(32, 'T'), "2026-12-03T12:00:00Z", rpub, rsig, rmember) ==
            "{\"token\":\"" + std::string(32, 'T') + "\",\"timestamp\":\"2026-12-03T12:00:00Z\",\"developer_public_key\":\"" +
            ed_pub + "\",\"developer_signature\":\"" + rsig + "\"}");
        check("...and nothing was regenerated or set aside", read_file(sidecar) == bad && count_aside(sec) == 0);
        write_file(sidecar, good);
        std::string hpub, hsig, hmember, herr;
        check("the QA redemption WITH the sidecar carries the hybrid proof",
            vclient::qa_service::redeem_proof(redeem, hpub, hsig, hmember, herr) && hpub == ed_pub &&
            hmember.rfind("\"hybrid_proof\":{", 0) == 0 &&
            vclient::qa_service::redeem_body(std::string(32, 'T'), "2026-12-03T12:00:00Z", hpub, hsig, hmember)
                .find("\",\"" + hmember.substr(1)) != std::string::npos);
        check("restored, it is the same key again", mpq::ensure_sidecar(&fpr) == mpq::Status::Ok && fpr == fpr1);

        // A sidecar naming ANOTHER Ed25519 key: set aside, replaced.
        std::string other = good;
        other.replace(other.find(ed_pub), ed_pub.size(), std::string(64, 'b'));
        write_file(sidecar, other);
        check("a sidecar of another key is set aside and replaced",
            mpq::ensure_sidecar(&fpr) == mpq::Status::Ok && count_aside(sec) == 1 && fpr != fpr1 &&
            field(read_file(sidecar), "ed25519_public_key") == ed_pub);
        // Malformed: set aside, replaced.
        write_file(sidecar, "{\"version\":2}");
        std::string fpr3;
        check("a malformed sidecar is set aside (never deleted) and replaced",
            mpq::ensure_sidecar(&fpr3) == mpq::Status::Ok && count_aside(sec) == 2 && fpr3 != fpr);
        check("dev_machine.cred is still untouched", read_file(cred) == cred_bytes);
        fpr1 = fpr3;
    }

    // ================================================== the DPoP device key (spec section 10)
    {
        check("no device key files yet", !fs::exists(store::device_file()) && !fs::exists(store::device_pq_file()));
        store::DeviceKey k;
        check("a new session's ML-DSA-65 key is made in memory", store::new_session_key(k) && k.mldsa && k.mldsa_pub.size() == 1952);
        check("...and nothing is written before its session exists", !fs::exists(store::device_pq_file()));
        check("it is written durably", store::persist_device_pq(k) && fs::exists(store::device_pq_file()));
        const std::string t = read_file(store::device_pq_file());
        check("the sidecar device file's format",
            t.rfind("{\"version\":1,\"alg\":\"ML-DSA-65\",\"public_key\":\"", 0) == 0 && field(t, "public_key").size() == 2603 &&
            !field(t, "private_blob").empty());
        check("it sits beside account_device.cred, which is not written",
            store::device_pq_file().parent_path() == store::device_file().parent_path() && !fs::exists(store::device_file()));
        store::DeviceKey back;
        check("a session marked ML-DSA-65 loads it", store::device_key(back, true) && back.mldsa && back.mldsa_pub == k.mldsa_pub);
        store::DeviceKey ed;
        check("a session saved before (no marker) keeps an Ed25519 key", store::device_key(ed, false) && !ed.mldsa &&
            fs::exists(store::device_file()));
        const std::string ed_file = read_file(store::device_file());
        check("account_device.cred's format is untouched", ed_file.rfind("{\"version\":1,\"public_key\":\"", 0) == 0 &&
            field(ed_file, "alg").empty());
        store::remove_eddsa_device_key();
        check("the stale Ed25519 key can be removed alone", !fs::exists(store::device_file()) && fs::exists(store::device_pq_file()));
        store::DeviceKey ed2;
        (void)store::device_key(ed2, false);
        store::remove_device_key();
        check("every sign-out removes both device keys", !fs::exists(store::device_file()) && !fs::exists(store::device_pq_file()));

        // The session's marker.
        store::Session s;
        s.refresh_token = "rt";
        s.email = "a@example.com";
        s.device_alg = store::kAlgMlDsa65;
        store::Session r;
        check("the session records its device key algorithm", store::save_session(s) && store::load_session(r) && r.device_alg == "ML-DSA-65");
        s.device_alg.clear();
        store::Session r2;
        check("a session without the marker reads as Ed25519", store::save_session(s) && store::load_session(r2) && r2.device_alg.empty());
        store::clear_session();
    }

    // ================================================== the DPoP proof (RFC 9449 + RFC 9964)
    {
        store::DeviceKey k;
        (void)store::new_session_key(k);
        const std::string url = "https://virule-api-staging.example.dev/v1/oauth/token";
        const std::string proof = acct::dpop_proof(k, "POST", url, "the-access-token");
        std::string h, p, s;
        check("an ML-DSA-65 proof is a compact JWS", jws(proof, h, p, s));
        const std::string header = b64url_text(h);
        std::string pub;
        check("header: typ dpop+jwt, alg ML-DSA-65, jwk {kty AKP, alg ML-DSA-65, pub} and nothing else",
            header == "{\"typ\":\"dpop+jwt\",\"alg\":\"ML-DSA-65\",\"jwk\":{\"kty\":\"AKP\",\"alg\":\"ML-DSA-65\",\"pub\":\"" +
                      pqc::b64url::encode(k.mldsa_pub) + "\"}}");
        std::vector<unsigned char> pubv;
        check("the jwk pub is the device key's 1952 bytes",
            pqc::b64url::decode(field(header, "pub"), pubv, 1952) && pubv == k.mldsa_pub);
        const std::string payload = b64url_text(p);
        unsigned char ath[32];
        (void)acct::sha256("the-access-token", ath);
        check("payload: htm, htu, iat, a fresh jti, ath",
            field(payload, "htm") == "POST" && field(payload, "htu") == url && payload.find("\"iat\":") != std::string::npos &&
            field(payload, "jti").size() >= 16 && field(payload, "ath") == acct::b64url(ath, 32));
        std::vector<unsigned char> sig;
        check("the signature is 3309 bytes of strict base64url", pqc::b64url::decode(s, sig, 3309));
        const std::string si = h + "." + p;
        check("it verifies (OpenSSL ML-DSA-65, pure, empty context) over header.payload",
            pqc::mldsa65_verify(k.mldsa_pub.data(), 1952, reinterpret_cast<const unsigned char*>(si.data()), si.size(), sig.data(), sig.size()));
        const std::string tampered = h + "." + acct::b64url(payload + " ");
        check("a tampered payload does not verify",
            !pqc::mldsa65_verify(k.mldsa_pub.data(), 1952, reinterpret_cast<const unsigned char*>(tampered.data()), tampered.size(),
                                 sig.data(), sig.size()));
        check("it fits the service's ML-DSA cap (12288)", proof.size() <= 12288);
        const std::string proof2 = acct::dpop_proof(k, "POST", url, "the-access-token");
        std::string h2, p2, s2;
        check("every proof has its own jti", jws(proof2, h2, p2, s2) && field(b64url_text(p2), "jti") != field(payload, "jti"));
        std::string thumb_input = "{\"alg\":\"ML-DSA-65\",\"kty\":\"AKP\",\"pub\":\"" + pqc::b64url::encode(k.mldsa_pub) + "\"}";
        check("the RFC 7638 thumbprint input the service binds to is computable from the proof's jwk",
            field(header, "pub") == pqc::b64url::encode(k.mldsa_pub) && !thumb_input.empty());

        // An existing session's EdDSA proof is unchanged.
        store::DeviceKey ed;
        (void)store::device_key(ed, false);
        const std::string ep = acct::dpop_proof(ed, "GET", url);
        std::string eh, epl, es;
        check("an EdDSA proof keeps its shape", jws(ep, eh, epl, es) &&
            b64url_text(eh) == "{\"typ\":\"dpop+jwt\",\"alg\":\"EdDSA\",\"jwk\":{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"" +
                               acct::b64url(ed.pk, 32) + "\"}}");
        std::vector<unsigned char> esig;
        const std::string esi = eh + "." + epl;
        check("...verifies with OpenSSL Ed25519", pqc::b64url::decode(es, esig, 64) &&
            pqc::ed25519_verify(ed.pk, 32, reinterpret_cast<const unsigned char*>(esi.data()), esi.size(), esig.data(), 64));
        check("...and keeps the EdDSA cap (2048)", ep.size() <= 2048);
        check("...and carries no ath without an access token", b64url_text(epl).find("\"ath\"") == std::string::npos);
        store::remove_device_key();
    }

    SetEnvironmentVariableW(L"LOCALAPPDATA", nullptr);
    fs::remove_all(root, ec);
    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
