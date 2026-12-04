#pragma once
// SIGNED RELEASE MANIFESTS WITH DOWNGRADE PROTECTION
// (VIRULE/docs/specs/post-quantum-cryptography.md section 7 and W5; owner
// brief 2026-12-03 item 10: hybrid manifest signing with dedicated keys and
// authenticated downgrade protection that preserves the authorized rollback
// and release withdrawal).
//
// THE TRUST BOUNDARY. Before this, a release manifest was an unsigned
// pointer: TLS to the pinned host, then exact size, exact SHA-256 and
// Authenticode on the bytes it names. A Client built from this source also
// requires the manifest ITSELF to carry VIRULE's hybrid signature (ML-DSA-65
// AND Ed25519, both required) by a key of purpose `manifest` from this
// build's own table (virule/core/pqc/hybrid_keys.hpp: a staging build holds
// only staging keys, a production build only production keys). The manifest
// keys never live on a Worker: the release engines sign on the owner's
// machine. Everything the Client USES from a manifest is inside the signed
// message; `channel` and anything else is never read.
//
// THE WIRE. Two members appended after every existing one (first-match
// scanners of older Clients and the permanent Setups read the same fields as
// before):  "serial":<integer>,"signature":"vh1.<kid>.<Ed25519>.<ML-DSA-65>"
// over
//   virule-admin-manifest.h1|kid|serial|version|url|sha256|size|minimum_client|withdrawn_csv
//   virule-client-manifest.h1|kid|serial|version|url|sha256|size|service_url|service_sha256|service_size
// THE CANONICAL FIELDS (one rule for every field, so the signer and this
// verifier agree without negotiation): a string field is the exact JSON
// string value the Client's first-match scanner reads (no case folding, no
// trimming); a number is the decimal of the integer the Client parsed; a
// field the manifest does not carry is EMPTY; withdrawn_csv is the Client's
// parsed `withdrawn` list (client/admin_version.hpp parse_withdrawn) joined
// by commas in manifest order (empty when the list is absent or cannot be
// read exactly). The serial is 1 to 18 digits, no leading zero.
//
// DOWNGRADE PROTECTION. The highest serial accepted per manifest KIND (Admin,
// Client) is persisted with the SHA-256 of the message it signed, per
// environment (client\manifest_serial_<kind>[.staging].json), written to a
// temporary file and moved into place. A lower serial is refused; an EQUAL
// serial is accepted only for the identical signed message; a higher serial
// is accepted and becomes the floor. An AUTHORIZED rollback is a NEW signed
// manifest with a higher serial naming the older version and its `withdrawn`
// list, so it passes through the ordinary update paths unchanged; replaying
// the manifest it replaced is refused.
//
// REFUSAL. An unsigned manifest, a wrong or unknown key, a key of another
// purpose or environment, a tampered field, a lower serial or an equal serial
// with a different message is refused exactly as a manifest that could not
// be fetched or read is refused today (the caller's existing failure path;
// update-health accounting unchanged). NO DEVELOPMENT SEAM relaxes it:
// --admin-manifest-url / --self-manifest-url change where the manifest comes
// from, never whether it must be signed.
//
// RESIDUAL (spec section 7): the floor lives in the Client's state directory,
// so an uninstall (which removes it) resets it; the permanent Setups and
// already-installed older Clients verify manifests as before; serving the
// newest signed manifest forever (freeze) is not prevented.

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <mutex>
#include <string>
#include <vector>

#include "shared/environment.hpp"
#include "shared/json_scan.hpp"
#include "shared/hybrid_table.hpp"
#include "shared/paths.hpp"
#include "virule/core/pqc/hybrid_keys.hpp"
#include "virule/core/pqc/hybrid_signature.hpp"
#include "virule/core/pqc/openssl_crypto.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace vclient::manifest_signature {

namespace pqc = virule::core::pqc;

inline constexpr const char* kAdminPrefix = "virule-admin-manifest.h1";
inline constexpr const char* kClientPrefix = "virule-client-manifest.h1";
inline constexpr size_t kMaxSerialDigits = 18;

enum class Kind { Admin, Client };

inline const char* kind_name(Kind k) { return k == Kind::Admin ? "admin" : "client"; }

// ------------------------------------------------------------ the fields --

struct AdminFields {
    std::string version, url, sha256, size, minimum_client, withdrawn_csv;
};

struct ClientFields {
    std::string version, url, sha256, size, service_url, service_sha256, service_size;
};

inline std::string join_csv(const std::vector<std::string>& v) {
    std::string out;
    for (size_t i = 0; i < v.size(); ++i) {
        if (i) out += ",";
        out += v[i];
    }
    return out;
}

/** The fields after the serial, in message order. */
inline std::string admin_rest(const AdminFields& f) {
    return f.version + "|" + f.url + "|" + f.sha256 + "|" + f.size + "|" + f.minimum_client + "|" + f.withdrawn_csv;
}

inline std::string client_rest(const ClientFields& f) {
    return f.version + "|" + f.url + "|" + f.sha256 + "|" + f.size + "|" + f.service_url + "|" +
           f.service_sha256 + "|" + f.service_size;
}

inline std::string number_text(const std::string& body, const char* name) {
    long long v = 0;
    return json_scan::find_number_in(body, 0, body.size(), name, v) ? std::to_string(v) : std::string();
}

inline std::string string_text(const std::string& body, const char* name) {
    std::string v;
    return json_scan::find_string_in(body, 0, body.size(), name, v) ? v : std::string();
}

/** The Admin manifest's signed fields, read by the same first-match scanner
 *  admin_install fetch_manifest reads them with; `withdrawn` is that
 *  function's parse_withdrawn result. */
inline AdminFields admin_fields_as_read(const std::string& body, const std::vector<std::string>& withdrawn) {
    AdminFields f;
    f.version = string_text(body, "version");
    f.url = string_text(body, "url");
    f.sha256 = string_text(body, "sha256");
    f.size = number_text(body, "size");
    f.minimum_client = string_text(body, "minimumClientVersion");
    f.withdrawn_csv = join_csv(withdrawn);
    return f;
}

/** The Client manifest's signed fields, as self_update fetch_manifest and
 *  service_install parse_artifact read them. */
inline ClientFields client_fields_as_read(const std::string& body) {
    ClientFields f;
    f.version = string_text(body, "version");
    f.url = string_text(body, "url");
    f.sha256 = string_text(body, "sha256");
    f.size = number_text(body, "size");
    f.service_url = string_text(body, "service_url");
    f.service_sha256 = string_text(body, "service_sha256");
    f.service_size = number_text(body, "service_size");
    return f;
}

inline std::string message(Kind kind, const std::string& kid, const std::string& serial, const std::string& rest) {
    return std::string(kind == Kind::Admin ? kAdminPrefix : kClientPrefix) + "|" + kid + "|" + serial + "|" + rest;
}

// ------------------------------------------------------- the appended pair --

struct Pair {
    bool has_serial = false;
    std::string serial_digits;   // canonical decimal
    long long serial = 0;
    bool has_signature = false;
    std::string token;           // vh1....
};

/** `"serial":<digits>` (first match): 1 to 18 digits, no leading zero, not
 *  followed by another digit, '.', 'e' or 'E'. */
inline bool read_serial(const std::string& body, std::string& digits, long long& value) {
    static const std::string kMarker = "\"serial\":";
    const size_t at = body.find(kMarker);
    if (at == std::string::npos) return false;
    size_t p = at + kMarker.size();
    const size_t b = p;
    while (p < body.size() && body[p] >= '0' && body[p] <= '9') ++p;
    const size_t n = p - b;
    if (n == 0 || n > kMaxSerialDigits || body[b] == '0') return false;
    if (p < body.size() && (body[p] == '.' || body[p] == 'e' || body[p] == 'E')) return false;
    digits = body.substr(b, n);
    long long v = 0;
    for (const char c : digits) v = v * 10 + (c - '0');
    value = v;
    return v > 0;
}

inline Pair read_pair(const std::string& body) {
    Pair p;
    p.has_serial = read_serial(body, p.serial_digits, p.serial);
    p.has_signature = json_scan::find_string_in(body, 0, body.size(), "signature", p.token) && !p.token.empty();
    return p;
}

// ---------------------------------------------------- the highest serial --

struct Highest {
    bool present = false;
    long long serial = 0;
    std::string message_sha256; // 64 lowercase hex
};

inline bool is_hex64(const std::string& s) {
    if (s.size() != 64) return false;
    for (const char c : s) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    return true;
}

/** A missing or unreadable record is no floor (logged by the caller). */
inline Highest load_highest(const std::filesystem::path& file) {
    Highest h;
    if (file.empty()) return h;
    std::ifstream in(file, std::ios::binary);
    if (!in) return h;
    const std::string t((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    std::string digits, hash;
    long long v = 0;
    if (!read_serial(t, digits, v)) return h;
    if (!json_scan::find_string_in(t, 0, t.size(), "message_sha256", hash) || !is_hex64(hash)) return h;
    h.present = true;
    h.serial = v;
    h.message_sha256 = hash;
    return h;
}

/** Temporary file, flushed, moved over the record (replace). */
inline bool save_highest(const std::filesystem::path& file, long long serial, const std::string& message_sha256) {
    if (file.empty()) return false;
    std::error_code ec;
    std::filesystem::create_directories(file.parent_path(), ec);
    const std::string body = "{\"version\":1,\"serial\":" + std::to_string(serial) + ",\"message_sha256\":\"" +
                             message_sha256 + "\"}\n";
#if defined(_WIN32)
    const std::wstring tmp = file.wstring() + L".tmp-" + std::to_wstring(GetCurrentProcessId());
    HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const BOOL ok = WriteFile(h, body.data(), (DWORD)body.size(), &written, nullptr) && written == body.size() &&
                    FlushFileBuffers(h);
    CloseHandle(h);
    if (!ok || !MoveFileExW(tmp.c_str(), file.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(tmp.c_str());
        return false;
    }
    return true;
#else
    const auto tmp = file.string() + ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) return false;
        out << body;
        if (!out) return false;
    }
    std::filesystem::rename(tmp, file, ec);
    return !ec;
#endif
}

enum class SerialVerdict { Accept, AcceptSame, Lower, EqualDifferent };

inline SerialVerdict judge(const Highest& h, long long serial, const std::string& message_sha256) {
    if (!h.present || serial > h.serial) return SerialVerdict::Accept;
    if (serial < h.serial) return SerialVerdict::Lower;
    return message_sha256 == h.message_sha256 ? SerialVerdict::AcceptSame : SerialVerdict::EqualDifferent;
}

/** The floor's file for this build's environment: staging and production
 *  Clients share client\, and both kinds of serial are epoch seconds, so a
 *  staging floor must never sit under a production manifest. */
inline std::filesystem::path serial_file(Kind kind) {
    const auto d = paths::client_state_dir();
    if (d.empty()) return d;
    std::wstring name = kind == Kind::Admin ? L"manifest_serial_admin" : L"manifest_serial_client";
    name += env::kStaging ? L".staging.json" : L".json";
    return d / name;
}

inline std::mutex& store_mutex() {
    static std::mutex m;
    return m;
}

// ------------------------------------------------------------ the check --

struct Outcome {
    bool accepted = false;
    std::string why;      // a refusal's reason, for the log (never a secret)
    long long serial = 0;
    std::string kid;
    bool floor_saved = false;
};

/**
 * Verify a fetched manifest: the appended pair, the hybrid signature over
 * the message rebuilt from `rest` (the caller's parsed fields, admin_rest /
 * client_rest) under a key of purpose `manifest` in `table`, then the serial
 * against the floor in `serial_file`, which an accepted higher serial
 * raises. `table` is data: production passes this build's own
 * kViruleHybridKeys (accept_manifest below), tests pass their own.
 */
inline Outcome check(Kind kind, const pqc::KeyEntry* table, size_t count, const std::filesystem::path& serial_file,
                     const std::string& body, const std::string& rest) {
    Outcome o;
    const Pair p = read_pair(body);
    if (!p.has_signature && !p.has_serial) {
        o.why = "manifest is unsigned";
        return o;
    }
    if (!p.has_serial) {
        o.why = "manifest serial missing or malformed";
        return o;
    }
    if (!p.has_signature || !pqc::is_hybrid_token(p.token)) {
        o.why = "manifest signature missing or not hybrid";
        return o;
    }
    pqc::TokenParts parts;
    if (!pqc::parse_token(p.token, parts)) {
        o.why = "manifest signature malformed";
        return o;
    }
    const std::string kid(parts.kid);
    const std::string msg = message(kind, kid, p.serial_digits, rest);
    const pqc::HybridResult r = pqc::verify_hybrid_in(table, count, pqc::Purpose::Manifest, msg, p.token);
    if (r != pqc::HybridResult::Valid) {
        o.why = std::string("manifest signature refused (") + pqc::hybrid_result_name(r) + ", kid " + kid + ")";
        return o;
    }
    unsigned char h[32];
    if (!pqc::sha256(reinterpret_cast<const unsigned char*>(msg.data()), msg.size(), h)) {
        o.why = "manifest digest failed";
        return o;
    }
    const std::string digest = pqc::to_lower_hex(h, 32);
    std::lock_guard<std::mutex> lock(store_mutex());
    const Highest floor = load_highest(serial_file);
    switch (judge(floor, p.serial, digest)) {
    case SerialVerdict::Lower:
        o.why = "manifest serial " + p.serial_digits + " is lower than the accepted " + std::to_string(floor.serial);
        return o;
    case SerialVerdict::EqualDifferent:
        o.why = "manifest serial " + p.serial_digits + " was already accepted for a different manifest";
        return o;
    case SerialVerdict::AcceptSame:
        o.floor_saved = true;
        break;
    case SerialVerdict::Accept:
        o.floor_saved = save_highest(serial_file, p.serial, digest);
        break;
    }
    o.accepted = true;
    o.serial = p.serial;
    o.kid = kid;
    return o;
}

/** This build's own table (shared/hybrid_table.hpp): the only call
 *  production code makes. */
inline Outcome accept_manifest(Kind kind, const std::filesystem::path& serial_file, const std::string& body,
                               const std::string& rest) {
    return check(kind, hybrid_table::data(), hybrid_table::size(), serial_file, body, rest);
}

} // namespace vclient::manifest_signature
