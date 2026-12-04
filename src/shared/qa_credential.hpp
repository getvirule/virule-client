#pragma once
// The native local QA tester credential store, EXACTLY as the VIRULE
// product defines it (qa_tester_credential in the VIRULE repository's
// qa_access_service.hpp; the save routine below is that code, ported with
// only the scanner/escape helpers renamed to this repository's shared
// modules). One format per store, one consumer contract:
//
//   <user data>\security\qa_tester.cred, JSON:
//   { "version": 1, "credentials": [ { "organization_id", "tester_id",
//     "machine_key", "bound_utc", "signature", "organization_name" } ] }
//
// The wrapper runtime (qa_runtime_client.hpp) reads this file at launch
// and requires the service signature over
// `virule-qa-tester.v2|org|tester|machine_key|bound_utc` to verify against
// the embedded VIRULE service key, and the local machine identity
// (dev_machine.cred) to reproduce machine_key. Do not invent a second
// store for it and do not change a byte of this shape.
//
// THE HYBRID STORE (post-quantum spec sections 3 and 6, I-5a; the store
// v2_mvp qa_access_service.hpp qa_tester_credential defines, kH1FileName):
// a SEPARATE file, so a legacy credential is never read as hybrid and a
// hybrid one never replaces the legacy entry already-shipped QA builds read
// (they also discard the whole legacy file above 64 KB, and a hybrid entry is
// about 4.6 KB). Same shape plus the file's "form":"h1" marker and each
// entry's machine_mldsa_fpr; `signature` is the `vh1.` token:
//
//   <user data>\security\qa_tester_h1.cred, JSON:
//   { "version": 1, "form": "h1", "credentials": [ { "organization_id",
//     "tester_id", "machine_key", "machine_mldsa_fpr", "bound_utc",
//     "signature", "organization_name" } ] }
//
// over `virule-qa-tester.h1|kid|org|tester|machine_key|machine_mldsa_fpr|bound_utc`
// (launch_policy.hpp qa_tester_message_h1; VIRULE_BACKEND src/v1/qa.ts),
// verified under a key of purpose `qa` from this build's own table. Wrappers
// built from the new source read only this file.

#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "shared/hybrid_table.hpp"
#include "shared/json_scan.hpp"
#include "virule/core/embargo_signing.hpp"
#include "virule/core/launch_policy.hpp"
#include "virule/core/pqc/hybrid_keys.hpp"

namespace vclient::qa_credential {

inline constexpr const char* kFileName = "qa_tester.cred";
// SUPER ADMIN QA TEST MODE writes here instead: an isolated namespace so a
// test redemption never replaces or contaminates the real tester
// credential store.
inline constexpr const char* kTestFileName = "qa_tester_test.cred";
// The hybrid store (and its test-mode namespace, v2_mvp kH1TestFileName).
inline constexpr const char* kH1FileName = "qa_tester_h1.cred";
inline constexpr const char* kH1TestFileName = "qa_tester_h1_test.cred";

struct Entry {
    std::string organization_id;
    std::string tester_id;
    std::string machine_key;
    std::string bound_utc;
    std::string signature;
    std::string organization_name; // display label for future diagnostics
    std::string machine_mldsa_fpr; // hybrid store only ('' in the legacy store)
};

// The credential grammar the service signed at redemption
// (virule-qa-tester.v2 in VIRULE_BACKEND src/v1/qa.ts).
inline std::string credential_message(const Entry& e) {
    return std::string("virule-qa-tester.v2|") + e.organization_id + "|" +
        e.tester_id + "|" + e.machine_key + "|" + e.bound_utc;
}

// The client verifies what it writes: the service's signature over the
// credential must check out against the embedded VIRULE public key before
// the file is touched (the wrapper re-verifies at every launch; a
// credential that fails here would be dead weight anyway).
inline bool signature_valid(const Entry& e) {
    return virule::core::embargo_signing::verify_virule_signature(
        credential_message(e), e.signature);
}

inline bool is_hybrid(const Entry& e) {
    return virule::core::launch_policy::is_hybrid_token(e.signature);
}

// The hybrid credential's message, under the kid its token names.
inline std::string h1_message(const Entry& e) {
    namespace lp = virule::core::launch_policy;
    return lp::qa_tester_message_h1(lp::hybrid_token_kid(e.signature), e.organization_id, e.tester_id,
                                    e.machine_key, e.machine_mldsa_fpr, e.bound_utc);
}

// A hybrid credential is VIRULE's when BOTH signatures of its `vh1.` token
// verify under a key of purpose `qa` in `table` (data: production passes
// this build's own table, below; tests pass their own).
inline bool h1_signature_valid_in(const virule::core::pqc::KeyEntry* table, size_t count, const Entry& e) {
    namespace lp = virule::core::launch_policy;
    namespace pqc = virule::core::pqc;
    if (!is_hybrid(e) || !lp::is_mldsa_fingerprint(e.machine_mldsa_fpr)) return false;
    return pqc::verify_hybrid_in(table, count, pqc::Purpose::Qa, h1_message(e), e.signature) ==
           pqc::HybridResult::Valid;
}

// This build's own table (shared/hybrid_table.hpp).
inline bool h1_signature_valid(const Entry& e) {
    return h1_signature_valid_in(hybrid_table::data(), hybrid_table::size(), e);
}

namespace detail {

inline std::vector<Entry> parse(const std::string& text, bool h1) {
    namespace js = vclient::json_scan;
    std::vector<Entry> out;
    size_t p = text.find('[');
    const size_t end = text.rfind(']');
    while (p != std::string::npos && end != std::string::npos && p < end) {
        const size_t ob = text.find('{', p);
        if (ob == std::string::npos || ob >= end) break;
        const size_t oe = text.find('}', ob);
        if (oe == std::string::npos || oe > end) break;
        Entry e;
        if (js::find_string_in(text, ob, oe, "organization_id", e.organization_id) &&
            js::find_string_in(text, ob, oe, "tester_id", e.tester_id)) {
            (void)js::find_string_in(text, ob, oe, "machine_key", e.machine_key);
            (void)js::find_string_in(text, ob, oe, "bound_utc", e.bound_utc);
            (void)js::find_string_in(text, ob, oe, "signature", e.signature);
            (void)js::find_string_in(text, ob, oe, "organization_name", e.organization_name);
            if (h1) (void)js::find_string_in(text, ob, oe, "machine_mldsa_fpr", e.machine_mldsa_fpr);
            out.push_back(std::move(e));
        }
        p = oe + 1;
    }
    return out;
}

inline std::string read_text(const std::filesystem::path& file) {
    std::ifstream in(file, std::ios::binary);
    if (!in) return "";
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

// The one writer of both stores (v2_mvp qa_tester_credential::detail::save_impl,
// ported): `h1` adds the file's form marker and each entry's fingerprint; the
// legacy store's bytes are exactly as before. Replaces any earlier entry for
// the same relationship. Best-effort atomic: temp file + rename.
inline bool save_impl(const std::filesystem::path& security_dir, const Entry& entry,
                      const char* file_name, bool h1) {
    namespace fs = std::filesystem;
    namespace js = vclient::json_scan;
    std::error_code ec;
    fs::create_directories(security_dir, ec);
    const fs::path file = security_dir / file_name;

    // Existing entries, minus the one being replaced.
    std::vector<Entry> kept;
    for (auto& e : parse(read_text(file), h1)) {
        if (e.organization_id != entry.organization_id || e.tester_id != entry.tester_id) {
            kept.push_back(std::move(e));
        }
    }
    kept.push_back(entry);

    std::string body = h1 ? "{\"version\":1,\"form\":\"h1\",\"credentials\":["
                          : "{\"version\":1,\"credentials\":[";
    bool first = true;
    for (const auto& e : kept) {
        if (!first) body += ",";
        first = false;
        body += "{\"organization_id\":\"" + e.organization_id +
            "\",\"tester_id\":\"" + e.tester_id +
            "\",\"machine_key\":\"" + e.machine_key;
        if (h1) body += "\",\"machine_mldsa_fpr\":\"" + e.machine_mldsa_fpr;
        body += "\",\"bound_utc\":\"" + e.bound_utc +
            "\",\"signature\":\"" + e.signature +
            "\",\"organization_name\":\"" +
            js::json_escape(e.organization_name) +
            "\"}";
    }
    body += "]}";

    const fs::path tmp = file.string() + ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) return false;
        out.write(body.data(), (std::streamsize)body.size());
        if (!out.good()) return false;
    }
    fs::rename(tmp, file, ec);
    if (ec) {
        // Rename over an open target can fail; fall back to a direct write.
        std::ofstream out(file, std::ios::binary | std::ios::trunc);
        if (!out) return false;
        out.write(body.data(), (std::streamsize)body.size());
        fs::remove(tmp, ec);
        return out.good();
    }
    return true;
}

} // namespace detail

// Every entry in the store, as written (no verification here; callers that
// act on an entry verify it). Used by the explicit account QA link.
inline std::vector<Entry> load(const std::filesystem::path& security_dir,
                               const char* file_name = kFileName) {
    return detail::parse(detail::read_text(security_dir / file_name), false);
}

// Every entry of the HYBRID store, as written.
inline std::vector<Entry> load_h1(const std::filesystem::path& security_dir,
                                  const char* file_name = kH1FileName) {
    return detail::parse(detail::read_text(security_dir / file_name), true);
}

// Save one verified credential, replacing any earlier entry for the same
// relationship. Best-effort atomic: temp file + rename. Byte-compatible
// with the Admin's writer. The LEGACY store: never given a hybrid credential.
inline bool save(const std::filesystem::path& security_dir, const Entry& entry,
                 const char* file_name = kFileName) {
    if (is_hybrid(entry)) return false;
    return detail::save_impl(security_dir, entry, file_name, false);
}

// The HYBRID store: only a `vh1.` credential naming a fingerprint.
inline bool save_h1(const std::filesystem::path& security_dir, const Entry& entry,
                    const char* file_name = kH1FileName) {
    if (!is_hybrid(entry) || !virule::core::launch_policy::is_mldsa_fingerprint(entry.machine_mldsa_fpr)) {
        return false;
    }
    return detail::save_impl(security_dir, entry, file_name, true);
}

} // namespace vclient::qa_credential
