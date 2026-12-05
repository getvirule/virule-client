#pragma once
// THE MACHINE'S ML-DSA-65 KEY: the sidecar `security\dev_machine_pq.cred`
// beside `dev_machine.cred` (docs/specs/post-quantum-cryptography.md section 4).
//
// WHY A SIDECAR. `dev_machine.cred` is read by every shipped Desktop, Client
// and wrapper, and each treats any version but 1 as unusable (the Desktop
// sets it aside, the Client overwrites it, the wrapper reports Malformed).
// Changing that file would destroy identities on machines running an older
// release. The sidecar adds the ML-DSA key WITHOUT touching it: older
// readers never open the sidecar.
//
// FORMAT (one JSON object, ASCII):
//   {"version":1,
//    "ed25519_public_key":"<64 lowercase hex: the dev_machine.cred key it belongs to>",
//    "mldsa65_public_key":"<base64url, 1952 bytes>",
//    "mldsa65_private_blob":"<base64 of the DPAPI CurrentUser blob of the 32-byte seed>"}
// DPAPI entropy is the owning credential's install id, exactly as
// dev_machine.cred protects its own seed, so the sidecar opens where, and
// only where, the credential it belongs to opens.
//
// CREATION RULES (spec section 4):
//   - created only when ABSENT, with CREATE_NEW (never rename-over), and
//     every caller re-reads the file after creating it or losing the race;
//   - the judgement, set-aside, create and re-read run under one named
//     mutex across processes (ensure(), "THE CROSS-PROCESS LOCK");
//   - a sidecar naming another Ed25519 key, structurally malformed, or whose
//     seed does not reproduce its recorded public key is set aside as
//     `dev_machine_pq.cred.unusable-<epoch>` (never deleted) and replaced;
//   - a DPAPI failure is NEVER a reason to regenerate: the caller's
//     operation fails as a service failure does today and is retried later.
// The wrapper only ever LOADS (it never creates or repairs a credential).

#include <cstdint>
#include <string>
#include <vector>

#include "virule/core/pqc/base64url.hpp"
#include "virule/core/pqc/openssl_crypto.hpp"
#include "virule/core/super_admin_license.hpp"

namespace virule::core::pqc::machine {

inline constexpr int kSidecarVersion = 1;
inline constexpr const wchar_t* kSidecarFileName = L"dev_machine_pq.cred";

struct Identity {
    std::vector<unsigned char> seed;   // 32 bytes; wipe with clear() when done
    std::vector<unsigned char> pub;    // 1952 bytes
    std::string fingerprint;           // lowercase hex SHA-256 of pub
    ~Identity() { if (!seed.empty()) secure_zero(seed.data(), seed.size()); }
};

enum class LoadResult {
    Ok,
    Absent,
    Malformed,        // unparsable, wrong shape, wrong version, bad encodings
    OtherKey,         // belongs to another Ed25519 identity
    UnprotectFailed,  // DPAPI refused (never a reason to regenerate)
    SeedMismatch,     // decrypted seed does not reproduce the recorded key
};

inline const char* load_result_name(LoadResult r) {
    switch (r) {
        case LoadResult::Ok:              return "ok";
        case LoadResult::Absent:          return "absent";
        case LoadResult::Malformed:       return "malformed";
        case LoadResult::OtherKey:        return "other_key";
        case LoadResult::UnprotectFailed: return "unprotect_failed";
        case LoadResult::SeedMismatch:    return "seed_mismatch";
    }
    return "unknown";
}

namespace detail {

namespace nacl = virule::core::super_admin::detail;

struct Fields {
    int version{0};
    std::string ed25519_public_key;
    std::string mldsa65_public_key;
    std::string mldsa65_private_blob;
};

inline bool parse(const std::string& text, Fields& out) {
    size_t i = 0;
    nacl::JsonValue root;
    if (!nacl::json_parse_value(text, i, root, 0)) return false;
    nacl::json_skip_ws(text, i);
    if (i != text.size() || root.type != nacl::JsonValue::Type::Object) return false;
    const auto* v = root.find("version");
    const auto* e = root.find("ed25519_public_key");
    const auto* p = root.find("mldsa65_public_key");
    const auto* b = root.find("mldsa65_private_blob");
    if (!v || v->type != nacl::JsonValue::Type::Number) return false;
    if (!e || e->type != nacl::JsonValue::Type::String) return false;
    if (!p || p->type != nacl::JsonValue::Type::String) return false;
    if (!b || b->type != nacl::JsonValue::Type::String) return false;
    if (v->number_raw != "1") return false;
    out.version = 1;
    out.ed25519_public_key = e->str;
    out.mldsa65_public_key = p->str;
    out.mldsa65_private_blob = b->str;
    return true;
}

inline bool is_lower_hex64(const std::string& s) {
    if (s.size() != 64) return false;
    for (const char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

inline std::string base64_encode(const std::vector<unsigned char>& in) {
    static const char* a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    size_t i = 0;
    for (; i + 3 <= in.size(); i += 3) {
        const unsigned v = (unsigned(in[i]) << 16) | (unsigned(in[i + 1]) << 8) | in[i + 2];
        out += a[(v >> 18) & 63]; out += a[(v >> 12) & 63]; out += a[(v >> 6) & 63]; out += a[v & 63];
    }
    if (in.size() - i == 1) {
        const unsigned v = unsigned(in[i]) << 16;
        out += a[(v >> 18) & 63]; out += a[(v >> 12) & 63]; out += "==";
    } else if (in.size() - i == 2) {
        const unsigned v = (unsigned(in[i]) << 16) | (unsigned(in[i + 1]) << 8);
        out += a[(v >> 18) & 63]; out += a[(v >> 12) & 63]; out += a[(v >> 6) & 63]; out += '=';
    }
    return out;
}

inline bool base64_decode(const std::string& s, std::vector<unsigned char>& out) {
    out.clear();
    if (s.empty() || s.size() % 4 != 0) return false;
    auto val = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    for (size_t i = 0; i < s.size(); i += 4) {
        int v[4];
        int pad = 0;
        for (int k = 0; k < 4; ++k) {
            const char c = s[i + k];
            if (c == '=') {
                if (i + 4 != s.size() || k < 2) return false;
                v[k] = 0;
                ++pad;
            } else {
                if (pad) return false;
                v[k] = val(c);
                if (v[k] < 0) return false;
            }
        }
        const unsigned w = (unsigned(v[0]) << 18) | (unsigned(v[1]) << 12) | (unsigned(v[2]) << 6) | unsigned(v[3]);
        out.push_back(static_cast<unsigned char>(w >> 16));
        if (pad < 2) out.push_back(static_cast<unsigned char>(w >> 8));
        if (pad < 1) out.push_back(static_cast<unsigned char>(w));
    }
    return true;
}

} // namespace detail

// Seams so a harness drives every branch without the real DPAPI.
struct Protector {
    bool (*protect)(const std::vector<unsigned char>& plain, const std::string& entropy,
                    std::vector<unsigned char>& blob);
    bool (*unprotect)(const std::vector<unsigned char>& blob, const std::string& entropy,
                      std::vector<unsigned char>& plain);
};

// Parse and open a sidecar TEXT for the Ed25519 identity `ed25519_public_hex`
// whose install id (the DPAPI entropy) is `install_id`.
inline LoadResult open_text(const std::string& text, const std::string& ed25519_public_hex,
                            const std::string& install_id, const Protector& prot, Identity& out) {
    out.seed.clear();
    out.pub.clear();
    out.fingerprint.clear();
    if (text.empty()) return LoadResult::Absent;
    detail::Fields f;
    if (!detail::parse(text, f)) return LoadResult::Malformed;
    if (!detail::is_lower_hex64(f.ed25519_public_key)) return LoadResult::Malformed;
    std::vector<unsigned char> pub, blob, seed;
    if (!b64url::decode(f.mldsa65_public_key, pub, kMlDsa65PublicKeyBytes)) return LoadResult::Malformed;
    if (!detail::base64_decode(f.mldsa65_private_blob, blob)) return LoadResult::Malformed;
    if (f.ed25519_public_key != ed25519_public_hex) return LoadResult::OtherKey;
    if (!prot.unprotect(blob, install_id, seed)) return LoadResult::UnprotectFailed;
    if (seed.size() != kMlDsa65SeedBytes) {
        if (!seed.empty()) secure_zero(seed.data(), seed.size());
        return LoadResult::SeedMismatch;
    }
    std::vector<unsigned char> derived;
    if (!mldsa65_public_from_seed(seed.data(), derived) || derived != pub) {
        secure_zero(seed.data(), seed.size());
        return LoadResult::SeedMismatch;
    }
    out.seed = std::move(seed);
    out.pub = std::move(pub);
    out.fingerprint = mldsa65_fingerprint(out.pub);
    return out.fingerprint.empty() ? LoadResult::SeedMismatch : LoadResult::Ok;
}

// A NEW sidecar text for this identity (fresh OS-random seed). The caller
// writes it with create-if-absent semantics and re-reads.
inline bool make_text(const std::string& ed25519_public_hex, const std::string& install_id,
                      const Protector& prot, std::string& text) {
    text.clear();
    if (!detail::is_lower_hex64(ed25519_public_hex) || install_id.empty()) return false;
    std::vector<unsigned char> seed(kMlDsa65SeedBytes);
    if (!os_random(seed.data(), seed.size())) return false;
    std::vector<unsigned char> pub, blob;
    const bool ok = mldsa65_public_from_seed(seed.data(), pub) && prot.protect(seed, install_id, blob);
    secure_zero(seed.data(), seed.size());
    if (!ok) return false;
    text = std::string("{\"version\":1,\"ed25519_public_key\":\"") + ed25519_public_hex +
           "\",\"mldsa65_public_key\":\"" + b64url::encode(pub) +
           "\",\"mldsa65_private_blob\":\"" + detail::base64_encode(blob) + "\"}";
    return true;
}

} // namespace virule::core::pqc::machine

#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
#include <dpapi.h>
#include <filesystem>
#include <fstream>
#include <iterator>
#pragma comment(lib, "crypt32.lib")

namespace virule::core::pqc::machine {

inline bool dpapi_protect_win(const std::vector<unsigned char>& plain, const std::string& entropy,
                              std::vector<unsigned char>& blob) {
    blob.clear();
    DATA_BLOB in{ static_cast<DWORD>(plain.size()), const_cast<BYTE*>(plain.data()) };
    DATA_BLOB ent{ static_cast<DWORD>(entropy.size()),
                   reinterpret_cast<BYTE*>(const_cast<char*>(entropy.data())) };
    DATA_BLOB out{};
    if (!CryptProtectData(&in, L"virule-dev-machine-pq", &ent, nullptr, nullptr,
                          CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        return false;
    }
    blob.assign(out.pbData, out.pbData + out.cbData);
    LocalFree(out.pbData);
    return true;
}

inline bool dpapi_unprotect_win(const std::vector<unsigned char>& blob, const std::string& entropy,
                                std::vector<unsigned char>& plain) {
    plain.clear();
    if (blob.empty()) return false;
    DATA_BLOB in{ static_cast<DWORD>(blob.size()), const_cast<BYTE*>(blob.data()) };
    DATA_BLOB ent{ static_cast<DWORD>(entropy.size()),
                   reinterpret_cast<BYTE*>(const_cast<char*>(entropy.data())) };
    DATA_BLOB dec{};
    if (!CryptUnprotectData(&in, nullptr, &ent, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &dec)) {
        return false;
    }
    plain.assign(dec.pbData, dec.pbData + dec.cbData);
    SecureZeroMemory(dec.pbData, dec.cbData);
    LocalFree(dec.pbData);
    return true;
}

inline Protector windows_protector() { return Protector{ &dpapi_protect_win, &dpapi_unprotect_win }; }

inline std::string read_file_text(const std::filesystem::path& p) {
    std::error_code ec;
    if (p.empty() || !std::filesystem::exists(p, ec) || ec) return "";
    std::ifstream f(p, std::ios::binary);
    if (!f) return "";
    return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

// WHERE A SIDECAR LIVES AND WHICH LOCK GUARDS IT. Every sidecar follows the
// rules at the top of this file. The Developer Machine sidecar (shared by the
// Desktop and the Client) is dev_machine_sidecar(); the Super Admin device's
// sidecar (virule/core/super_admin_device_pq.hpp) is another file under its
// own lock and its own DPAPI entropy, handled by this same code.
struct SidecarSpec {
    std::filesystem::path file;  // the sidecar's full path
    const wchar_t* mutex_name;   // the session-wide named mutex ensure() takes
};

// The Developer Machine sidecar's lock (THE CROSS-PROCESS LOCK, below).
inline constexpr const wchar_t* kEnsureMutexName = L"Local\\VIRULE-dev-machine-pq";
inline constexpr DWORD kEnsureLockWaitMs = 15000;

inline SidecarSpec dev_machine_sidecar(const std::filesystem::path& security_dir) {
    return SidecarSpec{ security_dir / kSidecarFileName, kEnsureMutexName };
}

// LOAD ONLY (the wrapper's entry point, and every caller's first step).
// `entropy` is the DPAPI entropy the seed is protected with (for the
// Developer Machine sidecar, the owning credential's install id).
inline LoadResult load(const SidecarSpec& spec, const std::string& ed25519_public_hex,
                       const std::string& entropy, Identity& out) {
    return open_text(read_file_text(spec.file), ed25519_public_hex, entropy, windows_protector(), out);
}

inline LoadResult load(const std::filesystem::path& security_dir, const std::string& ed25519_public_hex,
                       const std::string& install_id, Identity& out) {
    return load(dev_machine_sidecar(security_dir), ed25519_public_hex, install_id, out);
}

// THE CROSS-PROCESS LOCK. VIRULE Desktop and the VIRULE Client (and two
// instances of either) may ensure the same sidecar at the same moment. Every
// step that can CHANGE the file (the judgement that the file on disk is
// unusable, its set-aside, the create, and the re-read that reports the
// result) runs under ONE named mutex in the user's session, so no process
// can set aside a valid sidecar another process has just created and handed
// to its caller on the strength of a stale read. Both components take it
// through this ensure() (the Client vendors this header byte-identical). The
// wait is bounded: a process that cannot get the lock in time CHANGES
// NOTHING and reports what it read (an absent or unusable sidecar then fails
// that one operation, retried later; a usable one never needs the lock).
// Each sidecar has its own lock (SidecarSpec::mutex_name).

namespace detail {
class SessionLock {
public:
    SessionLock(const wchar_t* name, DWORD timeout_ms) {
        handle_ = CreateMutexW(nullptr, FALSE, name);
        if (!handle_) return;
        const DWORD w = WaitForSingleObject(handle_, timeout_ms);
        // WAIT_ABANDONED: a holder died mid-ensure; the lock is ours, and
        // the judgement below reads whatever it left (its writes are a
        // temporary file plus one move, so never a torn sidecar).
        held_ = (w == WAIT_OBJECT_0 || w == WAIT_ABANDONED);
    }
    ~SessionLock() {
        if (held_) ReleaseMutex(handle_);
        if (handle_) CloseHandle(handle_);
    }
    SessionLock(const SessionLock&) = delete;
    SessionLock& operator=(const SessionLock&) = delete;
    bool held() const { return held_; }

private:
    HANDLE handle_ = nullptr;
    bool held_ = false;
};
} // namespace detail

// CREATE-IF-ABSENT (Desktop and Client only). Returns the identity that is
// on disk afterwards, whoever wrote it. `why` names the outcome for the log.
// `install_id` is the DPAPI entropy (SidecarSpec's load()).
inline LoadResult ensure(const SidecarSpec& spec, const std::string& ed25519_public_hex,
                         const std::string& install_id, Identity& out, std::string* why = nullptr) {
    const std::filesystem::path& path = spec.file;
    // Fast path, no lock: a usable sidecar (or one DPAPI refuses, which is
    // never a reason to change anything) is answered as read.
    LoadResult r = load(spec, ed25519_public_hex, install_id, out);
    if (why) *why = load_result_name(r);
    if (r == LoadResult::Ok || r == LoadResult::UnprotectFailed) return r;
    detail::SessionLock lock(spec.mutex_name, kEnsureLockWaitMs);
    if (!lock.held()) {
        if (why) *why += "; lock unavailable, nothing changed";
        return r;
    }
    // THE JUDGEMENT, under the lock: what is on disk NOW decides (another
    // process may have created or repaired it since the read above).
    r = load(spec, ed25519_public_hex, install_id, out);
    if (why) *why = load_result_name(r);
    if (r == LoadResult::Ok || r == LoadResult::UnprotectFailed) return r;
    if (r == LoadResult::Malformed || r == LoadResult::OtherKey || r == LoadResult::SeedMismatch) {
        // Set aside, never delete. Only lock holders move this file, but a
        // lock-free reader (the fast path above, in any process) may hold it
        // open for a moment, which makes the move fail with a sharing
        // violation: retry briefly (bounded, about 2 s) before giving up.
        const std::wstring aside = path.wstring() + L".unusable-" + std::to_wstring(GetTickCount64());
        bool moved = false;
        for (int attempt = 0; attempt < 80 && !moved; ++attempt) {
            moved = MoveFileExW(path.c_str(), aside.c_str(), MOVEFILE_WRITE_THROUGH) != FALSE;
            if (!moved) {
                const DWORD e = GetLastError();
                if (e != ERROR_SHARING_VIOLATION && e != ERROR_ACCESS_DENIED && e != ERROR_LOCK_VIOLATION) break;
                Sleep(25);
            }
        }
        if (!moved) {
            // Another process may have replaced it meanwhile: re-read once.
            r = load(spec, ed25519_public_hex, install_id, out);
            if (why) *why = std::string("set-aside failed; reread ") + load_result_name(r);
            return r;
        }
        if (why) *why = std::string(load_result_name(r)) + " set aside";
    }
    std::string text;
    if (!make_text(ed25519_public_hex, install_id, windows_protector(), text)) {
        if (why) *why = "create failed";
        return LoadResult::Absent;
    }
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    // Written whole to a private temporary file, then moved into place
    // WITHOUT replace: a crash never leaves a half-written sidecar, and the
    // loser of a race never overwrites the winner's key.
    const std::wstring tmp = path.wstring() + L".tmp-" + std::to_wstring(GetCurrentProcessId()) +
                             L"-" + std::to_wstring(GetTickCount64());
    HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        const BOOL ok = WriteFile(h, text.data(), static_cast<DWORD>(text.size()), &written, nullptr) &&
                        written == text.size() && FlushFileBuffers(h);
        CloseHandle(h);
        if (!ok || !MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_WRITE_THROUGH)) {
            DeleteFileW(tmp.c_str());
            if (!ok && why) *why = "write failed";
        }
    } else if (why) {
        *why = "temporary file failed";
    }
    // Created or lost the race: what is on disk is the identity.
    r = load(spec, ed25519_public_hex, install_id, out);
    if (why) *why += std::string("; now ") + load_result_name(r);
    return r;
}

// The Developer Machine sidecar (`security\dev_machine_pq.cred`).
inline LoadResult ensure(const std::filesystem::path& security_dir, const std::string& ed25519_public_hex,
                         const std::string& install_id, Identity& out, std::string* why = nullptr) {
    return ensure(dev_machine_sidecar(security_dir), ed25519_public_hex, install_id, out, why);
}

} // namespace virule::core::pqc::machine
#endif // _WIN32
