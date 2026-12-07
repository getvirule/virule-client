#pragma once
// The managed VIRULE Admin installation (Phase 2).
//
// The client owns exactly ONE Admin install location:
// %LOCALAPPDATA%\Programs\VIRULE\Admin\. A development tree or a manually
// extracted copy anywhere else is never reported as installed, never
// updated, and never launched. The whole surface is three closed
// operations, driven by the browser over the bridge:
//
//   - status: installed yes/no, installed version, running yes/no
//   - install/update: the verified staged pipeline below
//   - open: launch the installed virule.exe, and nothing else
//
// THE VERIFIED STAGED PIPELINE (install and update are the same path; an
// update never touches the live install file-by-file):
//   1. fetch the approved Admin manifest from virule.app;
//   2. validate it structurally (version grammar, an HTTPS
//      github.com/getvirule/virule-overlay-releases/releases/download/ url,
//      64-hex sha256, bounded size, minimumClientVersion), then require
//      VIRULE's hybrid manifest signature over every field used and a
//      serial no lower than the highest accepted
//      (shared/manifest_signature.hpp; post-quantum spec section 7);
//   3. download the package to staging, streamed, capped at the manifest's
//      declared size, hashed while downloading;
//   4. exact size, then exact SHA-256 (the gate that never has a waiver);
//   5. extract into a staging directory beside the target; every entry is
//      zip-slip guarded by the shared zip entry name rule
//      (virule/core/zip_entry.hpp);
//   6. verify Authenticode + the VIRULE signer identity on every
//      VIRULE-owned executable/component in the staged tree;
//   7. place atomically: fresh install is ONE directory rename; update is
//      live -> Admin.previous, staging -> Admin, and a failed swap renames
//      the previous install straight back, so a known-good install always
//      survives;
//   8. record the manifest's version in client-owned state (the Admin
//      binaries are never probed for a version);
//   9. desktop shortcut if the browser's pending intent asked for one;
//  10. on a FRESH install, launch the installed Admin automatically.
//
// THE CLIENT OWNS THE UPDATE LIFECYCLE (owner spec 2026-09-03): an update
// that finds the Admin running tells no one to close anything by hand.
// After a short grace (the surfaces that initiated the update show the
// approved "Shutting down VIRULE" messaging during it), the client closes
// the Admin GRACEFULLY (WM_CLOSE, the same path as the user's own close
// button; never TerminateProcess), waits for it to exit, performs the
// verified staged update, and relaunches the Admin it closed. An Admin
// that refuses to close changes nothing: admin_running is still the
// answer, and the known-good install survives untouched.
//
// THE SILENT UPDATE CHECK: the client caches the approved manifest's
// version (startup, a periodic recheck while serving, and on the Admin
// Settings query) so the Admin can show "Update available" without owning
// any manifest logic itself. Checking is automatic; INSTALLING is always
// user-initiated.
//
// BROWSER STATE IS INTENT, NOT AUTHORIZATION - and this operation needs no
// browser-side authorization because everything installed is gated by the
// hybrid-signed approved manifest's hash plus the VIRULE Authenticode
// identity (the Virule-Setup trust decision, with the manifest itself now
// signed). If the browser closes after handing the
// install over, the client finishes on its own and the Admin still opens.

#include <atomic>
#include <functional>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <vector>

#include "client/admin_version.hpp"
#include "client/bridge.hpp"
#include "client/result_card.hpp"
#include "shared/client_state.hpp"
#include "shared/environment.hpp"
#include "shared/http_client.hpp"
#include "shared/json_scan.hpp"
#include "shared/lifecycle_intent.hpp"
#include "shared/logging.hpp"
#include "shared/machine_identity.hpp"
#include "shared/manifest_request.hpp"
#include "shared/manifest_signature.hpp"
#include "shared/paths.hpp"
#include "shared/update_health.hpp"
#include "shared/usage_checkin.hpp"
#include "shared/verify_binary.hpp"
#include "virule/core/time.hpp"
#include "virule/core/zip_entry.hpp"
#include "shared/version.h"

#include "miniz/miniz.h"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <tlhelp32.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <objbase.h>
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shell32.lib")
#endif

namespace vclient::admin_install {

// The approved Admin manifest: the environment's own site decides which
// release is approved; GitHub only stores the bytes. Both values come from
// the ONE environment seam (shared/environment.hpp), so production and
// staging differ by configuration and by nothing else.
constexpr const wchar_t* kManifestHost = env::kAdminManifestHost;
constexpr const wchar_t* kManifestPath = env::kAdminManifestPath;
constexpr size_t kMaxManifestBytes = 16 * 1024;

// The prefix every manifest package url must carry: a DIRECT versioned
// release-asset URL of this environment's Admin release repository,
// nothing else.
constexpr const char* kPackageUrlPrefix = env::kAdminPackageUrlPrefix;

// Hard ceiling on the declared package size (the manifest's own size is the
// operative cap; this bounds the manifest itself).
constexpr unsigned long long kMaxPackageBytes = 2ull * 1024ull * 1024ull * 1024ull;

// The identity every VIRULE-owned staged binary must be signed with, and
// whether a signature is required at all. Both come from the environment
// seam: production always requires one, and a STAGING build (which alone
// defines VIRULE_ENV_STAGING) does not, because staging artifacts are
// deliberately never signed. The exact-size and exact-SHA-256 gates below
// are NOT relaxed in either environment.
constexpr const wchar_t* kExpectedSigner = env::kExpectedSigner;
constexpr bool kRequireAuthenticode = env::kRequireAuthenticode;

// ---- development seams (set once by main.cpp before serving) ----
// The same two seams the client self-update has: --dev-unsigned relaxes
// ONLY the Authenticode gates (a test sandbox has no signed Admin
// binaries), and --admin-manifest-url= points the approved-manifest fetch
// at a local server, relaxing ONLY the host and the package-repository
// pin. Grammar, exact size, the exact-hash gate and the manifest's hybrid
// signature and serial hold exactly as in production. Both are inert in a normal install (never set by anything
// but an explicit command line, and honored only in a staging build or a
// sandboxed run: shared/dev_seams.hpp, audit L-24).
inline bool g_dev_unsigned = false;
inline std::wstring g_manifest_override; // empty = production virule.app

// Every VIRULE-owned binary the package must carry, verified in the staged
// tree before placement (stock CEF runtime files are third-party and carry
// no VIRULE signature). Paths are relative to the package root.
inline const wchar_t* kRequiredSigned[] = {
    L"virule.exe",
    L".resources\\admin\\ViruleAdminHost.exe",
    L".resources\\bin\\Win32\\SidecarK32.dll",
    L".resources\\bin\\Win32\\SidecarKHost.exe",
    L".resources\\bin\\x64\\SidecarK64.dll",
    L".resources\\bin\\x64\\SidecarKHost.exe",
};

// VIRULE-owned binaries that newer packages carry and older ones do not:
// verified exactly like the list above WHEN PRESENT, so a package carrying
// one unsigned is refused, while an older approved package (or a validated
// Admin.previous) without it stays installable. ViruleUIHelper.exe is the
// Admin's CEF subprocess host (2026-10-06); a host without it beside it runs
// its CEF children from its own image, as before.
inline const wchar_t* kSignedIfPresent[] = {
    L".resources\\admin\\ViruleUIHelper.exe",
};

// Every unsigned file the package must also carry. outreach_providers.json
// is the owner's registered Google and Microsoft application configuration:
// an installed Admin connects a mailbox by signing in, and only because this
// file sits beside virule.exe (mail_provider.cpp, source 2). A package
// without it is broken (Connect would fail as an application error), so it
// is refused exactly like a missing signed component, and every update
// re-places it with the rest of the tree, which is how it survives the
// Admin swap. Existence only: it is data, not a signed binary.
inline const wchar_t* kRequiredFiles[] = {
    L"outreach_providers.json",
};

// ONE install/update at a time; the flag also holds the client self-update
// swap and the Setup continuation card off a running operation.
inline std::atomic<bool> g_busy{ false };

// ONE UPDATE ACTION CONVERGES BOTH (owner spec 2026-09-16, v0.8.5): every
// user-initiated Admin install / update / launch handoff also forces the
// client's OWN self-update check right away, instead of leaving the client
// to its 6-hour timer while the Admin moves. main.cpp installs the hook
// (self_update.hpp sits above this header in the include graph); it runs
// the check on its own thread, and the swap itself still waits for the
// safe takeover point after this operation, so nothing here changes the
// Admin update's timing or feedback.
inline std::function<void()> g_on_user_operation;

// THE ADMIN UPDATE RESUMES AFTER THE CLIENT'S OWN SWAP (0.9.15; VIRULE
// docs: the Admin depends on the Client, and the two never run as an
// incompatible pair). The approved Admin manifest names the Client it
// needs (`minimumClientVersion`, published from the Admin's one definition
// virule/core/client_requirement.hpp). When this client is OLDER than that:
//
//   - the check still records the approved Admin version (Settings offers
//     the update as usual) and the requirement (`g_required_client`), and
//     starts this client's own self-update check at once, so the staged
//     client swaps at the next safe point (seconds on an idle machine): the
//     next Settings ask, or the next launch, finds a current client and
//     the Admin update simply works. No six-hour wait, no Windows restart.
//   - an Admin install/update the person asks for meanwhile (Settings
//     Update, virule.app, update-on-launch) does NOT install an Admin this
//     client cannot serve: the pipeline refuses it (the manifest gate
//     below) and instead RECORDS the request (paths::pending_admin_update_file:
//     the desktop-shortcut choice, the native-feedback choice, when, and
//     which client recorded it), asks for the self-update now
//     (g_on_client_update_required, installed by main.cpp: the synchronous
//     staging and the swap as soon as this operation has released the
//     safe point), and answers "client_update". The NEW client, at
//     startup (resume_pending_update), runs that Admin update itself:
//     the Admin is closed gracefully, the native "Updating…" card shows,
//     the verified pipeline runs, the Admin relaunches. The Admin's
//     Settings overlay keeps waiting through the swap because `status`
//     reports `updating:true` while the record stands (status_json).
//   - a record is honored once and only while fresh (kPendingAdminUpdateMaxAgeS);
//     a client that finds its own version named in the record (its swap
//     failed or was rolled back) does not ask again: the update fails
//     visibly and stays offered, never a loop.
inline std::function<void()> g_on_client_update_required;
// When this process started (static initialization): a record this very
// version wrote AFTER that is this process's own operation waiting for its
// swap, not a leftover of a failed one.
inline const long long g_started_utc = (long long)time(nullptr);
inline std::mutex g_required_client_mutex;
inline std::string g_required_client;          // "" = the manifest names none
inline std::string g_client_update_asked_for;  // the requirement already asked for
constexpr long long kPendingAdminUpdateMaxAgeS = 30ll * 60ll;

struct PendingAdminUpdate {
    bool present = false;
    bool shortcut = false;
    bool native_feedback = false;
    bool launch_after = false;    // the update-on-launch handoff: open the Admin once updated
    bool from_page = false;       // a website-started operation: its native card shows from the start
    long long requested_utc = 0;
    std::string recorded_by;      // the client version that wrote it
};
// What the operation in flight asked for, for the pipeline's backstop gate.
inline std::atomic<bool> g_native_feedback_requested{ false };
inline std::atomic<bool> g_launch_after_requested{ false };
inline std::atomic<bool> g_from_page_requested{ false };

inline PendingAdminUpdate load_pending_admin_update() {
    PendingAdminUpdate p;
    const auto file = paths::pending_admin_update_file();
    if (file.empty()) return p;
    std::ifstream in(file, std::ios::binary);
    if (!in) return p;
    std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (text.size() > 4096) return p;
    long long version = 0;
    if (!json_scan::find_number_in(text, 0, text.size(), "version", version) || version != 1) return p;
    p.shortcut = text.find("\"shortcut\":true") != std::string::npos;
    p.native_feedback = text.find("\"native_feedback\":true") != std::string::npos;
    p.launch_after = text.find("\"launch_after\":true") != std::string::npos;
    p.from_page = text.find("\"from_page\":true") != std::string::npos;
    (void)json_scan::find_number_in(text, 0, text.size(), "requested_utc", p.requested_utc);
    (void)json_scan::find_string_in(text, 0, text.size(), "recorded_by", p.recorded_by);
    p.present = p.requested_utc > 0;
    return p;
}

inline bool save_pending_admin_update(bool shortcut, bool native_feedback, bool launch_after,
                                      bool from_page = false) {
    const auto file = paths::pending_admin_update_file();
    if (file.empty()) return false;
    std::error_code ec;
    std::filesystem::create_directories(file.parent_path(), ec);
    std::string body = "{\"version\":1,\"shortcut\":";
    body += shortcut ? "true" : "false";
    body += ",\"native_feedback\":";
    body += native_feedback ? "true" : "false";
    body += ",\"launch_after\":";
    body += launch_after ? "true" : "false";
    body += ",\"from_page\":";
    body += from_page ? "true" : "false";
    body += ",\"requested_utc\":" + std::to_string((long long)time(nullptr));
    body += ",\"recorded_by\":\"" VIRULE_CLIENT_VERSION_STRING "\"}";
    std::ofstream out(file, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write(body.data(), (std::streamsize)body.size());
    return out.good();
}

inline void clear_pending_admin_update() {
    std::error_code ec;
    std::filesystem::remove(paths::pending_admin_update_file(), ec);
}

// A fresh record exists: an Admin update is owed once this client has
// replaced itself (or, on the new client, is about to run).
inline bool pending_admin_update_fresh() {
    const PendingAdminUpdate p = load_pending_admin_update();
    return p.present && (long long)time(nullptr) - p.requested_utc < kPendingAdminUpdateMaxAgeS;
}

// UNINSTALL WINS (owner decision 2026-09-04): an explicit uninstall that
// finds an update in flight cancels it back to a known-good filesystem
// state instead of waiting out a 300MB transfer. The pipeline checks this
// at every stage boundary (and inside the download loop); a cancelled
// operation cleans its staging and reports "failed". The flag is only ever
// set by the uninstall sequence.
inline std::atomic<bool> g_cancel{ false };

// Ask an in-flight operation to stop and wait (bounded) until it has
// unwound to a known-good state. True = no operation is running any more.
inline bool cancel_active_operation_and_wait(unsigned long long wait_ms) {
    if (!g_busy.load()) return true;
    g_cancel.store(true);
    const ULONGLONG deadline = GetTickCount64() + wait_ms;
    while (g_busy.load() && GetTickCount64() < deadline) Sleep(250);
    g_cancel.store(false);
    return !g_busy.load();
}

// ---- status ----

inline bool admin_installed() {
    std::error_code ec;
    return std::filesystem::exists(paths::installed_admin_exe(), ec) && !ec;
}

// ---- the authoritative installed-version record ----
// THE FALSE "UP TO DATE" FIX (2026-09-03): the installed Admin's version
// used to live ONLY in client state.json, which a client reinstall/reset
// removes and recreates while the managed Admin survives, so the browser
// could compare the approved manifest against stale or empty knowledge.
// The version now travels WITH the payload: the staged pipeline writes
// `installed-release.json` into the staging tree BEFORE the atomic
// placement, so the file and the binaries can never disagree, and it is
// recovered from there whenever client state was lost. state.json keeps a
// mirror (it also covers pre-metadata installs).

inline std::filesystem::path installed_release_file() {
    const auto d = paths::admin_install_dir();
    return d.empty() ? d : d / L"installed-release.json";
}

// The version recorded inside the managed install itself; "" when the
// file is missing (a pre-metadata install) or malformed.
inline std::string installed_release_version() {
    const auto file = installed_release_file();
    if (file.empty()) return "";
    std::ifstream in(file, std::ios::binary);
    if (!in) return "";
    std::string text((std::istreambuf_iterator<char>(in)),
                     std::istreambuf_iterator<char>());
    if (text.size() > 4096) return "";
    std::string version;
    if (!json_scan::find_string_in(text, 0, text.size(), "version", version) ||
        !is_version_grammar(version)) {
        return "";
    }
    return version;
}

// The one answer everything reports: in-install metadata first, the
// state.json mirror second. "" = genuinely unknown (a pre-metadata install
// whose client state was lost); callers must never turn unknown into a
// currency claim.
inline std::string authoritative_admin_version() {
    if (!admin_installed()) return "";
    const std::string from_install = installed_release_version();
    if (!from_install.empty()) return from_install;
    return state::load().admin_version;
}

// Startup reconciliation: heal whichever record is missing or stale. The
// in-install metadata is the authority when present; a pre-metadata
// install with surviving state gets the metadata file written so the
// version becomes recoverable from then on.
inline void reconcile_installed_version() {
    if (!admin_installed()) return;
    const std::string from_install = installed_release_version();
    if (!from_install.empty()) {
        (void)state::update([&](state::State& s) {
            if (s.admin_version == from_install) return false;
            log::client("admin: recovered installed version " + from_install +
                        " from install metadata (state said '" +
                        s.admin_version + "')");
            s.admin_version = from_install;
            return true;
        });
        return;
    }
    const auto s = state::load();
    if (!s.admin_version.empty()) {
        std::ofstream out(installed_release_file(),
                          std::ios::binary | std::ios::trunc);
        if (out) {
            const std::string body = "{\"version\":\"" +
                json_scan::json_escape(s.admin_version) + "\"}";
            out.write(body.data(), (std::streamsize)body.size());
            log::client("admin: wrote install metadata from state (" +
                        s.admin_version + ")");
        }
    }
}

// Is this directory a complete, known-good managed Admin installation
// that may be promoted back to Admin\? The bar is the pipeline's own:
// the atomic install metadata must be present and well-formed, and every
// required VIRULE-signed component must exist and carry a valid VIRULE
// signature (--dev-unsigned relaxes only the signature half, exactly as
// it does for the client's own self-update). Anything less is never
// restored: a normal repair/install stays the recovery path, and the
// rejected tree is left in place untouched (the next pipeline run clears
// it as debris; startup destroys nothing it cannot vouch for).
inline bool previous_install_restorable(const std::filesystem::path& previous,
                                        std::string& why) {
    std::error_code ec;
    {
        std::ifstream in(previous / L"installed-release.json", std::ios::binary);
        if (!in) {
            why = "no install metadata";
            return false;
        }
        std::string text((std::istreambuf_iterator<char>(in)),
                         std::istreambuf_iterator<char>());
        std::string version;
        if (text.size() > 4096 ||
            !json_scan::find_string_in(text, 0, text.size(), "version", version) ||
            !is_version_grammar(version)) {
            why = "install metadata malformed";
            return false;
        }
    }
    for (const wchar_t* rel : kRequiredSigned) {
        const auto p = previous / rel;
        ec.clear();
        if (!std::filesystem::exists(p, ec) || ec) {
            why = "required component missing: " + p.filename().string();
            return false;
        }
        if (kRequireAuthenticode && !g_dev_unsigned &&
            (!verify_binary::authenticode_valid(p) ||
             !verify_binary::signed_by(p, kExpectedSigner))) {
            why = "signature verification failed: " + p.filename().string();
            return false;
        }
    }
    for (const wchar_t* rel : kSignedIfPresent) {
        const auto p = previous / rel;
        ec.clear();
        if (!std::filesystem::exists(p, ec) || ec) continue;
        if (kRequireAuthenticode && !g_dev_unsigned &&
            (!verify_binary::authenticode_valid(p) ||
             !verify_binary::signed_by(p, kExpectedSigner))) {
            why = "signature verification failed: " + p.filename().string();
            return false;
        }
    }
    return true;
}

// STARTUP RESIDUE RECONCILIATION (uninstall corrective pass 2026-09-04;
// hardened by the P2 pass, audit H3): an interrupted update (crash, power
// loss, a kill between the two swap renames, an uninstall cancelling
// mid-pipeline whose helper then failed) must not strand the managed tree
// in an ambiguous state. If the live Admin\ is missing but a VALIDATED
// known-good Admin.previous survives, restore it locally, so the install
// never reads as absent and never forces a needless full re-download; a
// previous tree that fails validation is never promoted (and never
// deleted here). Stale staging and a stale download are always debris:
// this runs once at client startup, before any operation can be in
// flight, so nothing owns them. Runs BEFORE any Admin install or launch
// decision (the reconciliation-order contract in main.cpp).
inline void reconcile_startup_residue() {
    if (g_busy.load()) return;
    std::error_code ec;
    const auto admin_dir = paths::admin_install_dir();
    const auto previous = paths::admin_previous_dir();
    if (!admin_dir.empty() && !previous.empty() &&
        !std::filesystem::exists(admin_dir, ec) &&
        std::filesystem::exists(previous, ec)) {
        std::string why;
        if (previous_install_restorable(previous, why)) {
            ec.clear();
            std::filesystem::rename(previous, admin_dir, ec);
            if (!ec) {
                log::client("admin: recovered known-good install from Admin.previous");
            } else {
                log::client("admin: Admin.previous restore rename failed");
            }
        } else {
            log::client("admin: Admin.previous NOT restored (" + why +
                        "); normal install/repair remains the path");
        }
    }
    ec.clear();
    if (std::filesystem::exists(paths::admin_staging_dir(), ec)) {
        ec.clear();
        std::filesystem::remove_all(paths::admin_staging_dir(), ec);
        log::client("admin: removed stale Admin.staging");
    }
    ec.clear();
    if (std::filesystem::exists(paths::admin_download_zip(), ec)) {
        ec.clear();
        std::filesystem::remove(paths::admin_download_zip(), ec);
        log::client("admin: removed stale admin-download.zip");
    }
}

// Is any process running out of the managed Admin directory (virule.exe,
// ViruleAdminHost.exe, the CEF subprocesses)? Image-path prefix match, so a
// development copy or a D:\Virule deployment never reads as "running".
inline bool admin_running() {
    const auto dir = paths::admin_install_dir();
    if (dir.empty()) return false;
    std::wstring prefix = dir.wstring();
    if (prefix.empty()) return false;
    if (prefix.back() != L'\\') prefix += L'\\';
    for (wchar_t& c : prefix) c = (wchar_t)towlower(c);

    bool found = false;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snap, &entry)) {
        do {
            HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                                      entry.th32ProcessID);
            if (!proc) continue;
            wchar_t image[MAX_PATH * 2] = {};
            DWORD n = (DWORD)(sizeof(image) / sizeof(image[0]));
            if (QueryFullProcessImageNameW(proc, 0, image, &n)) {
                std::wstring path(image, n);
                for (wchar_t& c : path) c = (wchar_t)towlower(c);
                if (path.rfind(prefix, 0) == 0) found = true;
            }
            CloseHandle(proc);
        } while (!found && Process32NextW(snap, &entry));
    }
    CloseHandle(snap);
    return found;
}

inline HWND find_real_admin_window(); // below, with the other window proofs

// The status block the bridge's status answer embeds. Version comes from
// the authoritative install metadata (state.json is only its mirror) and
// is reported only while the install actually exists. An empty version
// with installed:true means GENUINELY UNKNOWN, and the browser renders it
// as installed-with-no-currency-claim, never as "up to date".
inline std::string status_json() {
    const bool installed = admin_installed();
    std::string version;
    if (installed) version = authoritative_admin_version();
    std::string out = "{\"installed\":";
    out += installed ? "true" : "false";
    out += ",\"version\":\"" + json_scan::json_escape(version) + "\"";
    out += ",\"running\":";
    out += (installed && admin_running()) ? "true" : "false";
    // "open" (owner brief 2026-12-07: "Currently open must mean that the
    // actual Desktop application is open, not that a process exists, a
    // launch was requested, or installation is occurring in the
    // background"): the REAL Desktop window is up (find_real_admin_window:
    // "VIRULE Admin", ViruleAdminHost.exe in the managed directory, never a
    // dialog, never the splash). `running` stays the process claim the
    // update and close paths need (a windowless delivery host, a backup
    // flush on close and a starting launcher all count there, never here).
    out += ",\"open\":";
    out += (installed && find_real_admin_window() != nullptr) ? "true" : "false";
    // The ONE install/update operation is in flight (page-driven, Settings,
    // or the launch handoff alike). virule.app reads this to show its
    // "Updating…" state instead of contradicting a live update; it also
    // covers the swap instant where installed/version read transitional.
    out += ",\"updating\":";
    // An Admin update owed after this client's own swap is still ONE
    // transaction in flight (the Settings overlay keeps waiting on it).
    out += (g_busy.load() || pending_admin_update_fresh()) ? "true" : "false";
    out += "}";
    return out;
}

// ---- open ----

// The managed Admin directory as a lower-cased, backslash-terminated
// prefix; empty when no install location is known. Every window proof in
// this file matches process images against it: ONLY a process running out
// of the managed directory counts as VIRULE's.
inline std::wstring managed_admin_prefix() {
    const auto dir = paths::admin_install_dir();
    if (dir.empty()) return {};
    std::wstring prefix = dir.wstring();
    if (prefix.empty()) return {};
    if (prefix.back() != L'\\') prefix += L'\\';
    for (wchar_t& c : prefix) c = (wchar_t)towlower(c);
    return prefix;
}

// The lower-cased full image path of the process owning hwnd; empty when
// it cannot be read (no window, no process, no access).
inline std::wstring window_process_image(HWND hwnd) {
    if (hwnd == nullptr) return {};
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid == 0) return {};
    HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!proc) return {};
    wchar_t image[MAX_PATH * 2] = {};
    DWORD n = (DWORD)(sizeof(image) / sizeof(image[0]));
    const bool got = QueryFullProcessImageNameW(proc, 0, image, &n) != 0;
    CloseHandle(proc);
    if (!got) return {};
    std::wstring path(image, n);
    for (wchar_t& c : path) c = (wchar_t)towlower(c);
    return path;
}

// True when hwnd belongs to a process running out of the managed Admin
// directory (virule.exe, ViruleAdminHost.exe, ...). Says nothing about
// visibility or z-order; callers add the question they need.
inline bool is_managed_admin_window(HWND hwnd, const std::wstring& prefix) {
    if (hwnd == nullptr || prefix.empty()) return false;
    const std::wstring image = window_process_image(hwnd);
    return !image.empty() && image.rfind(prefix, 0) == 0;
}

// The running managed Admin's top-level window, or nullptr. The Admin's
// main window is a CEF Views window (Chromium's own class), so the stable
// match is: a visible, unowned top-level window whose owning process runs
// out of the managed Admin directory. virule.exe's startup splash matches
// too (it is a VIRULE surface). VISIBLE HERE MEANS THE WINDOW FLAG ONLY:
// this proves a surface exists, never that the user can see it (another
// window may cover it). The retirement below asks that second question.
inline HWND find_running_admin_window() {
    const std::wstring prefix = managed_admin_prefix();
    if (prefix.empty()) return nullptr;

    struct Ctx { const std::wstring* prefix; HWND found; };
    Ctx ctx{ &prefix, nullptr };
    EnumWindows(
        [](HWND hwnd, LPARAM lp) -> BOOL {
            auto* ctx = (Ctx*)lp;
            if (!IsWindowVisible(hwnd)) return TRUE;
            if (GetWindow(hwnd, GW_OWNER) != nullptr) return TRUE;
            if (!is_managed_admin_window(hwnd, *ctx->prefix)) return TRUE;
            ctx->found = hwnd;
            return FALSE;
        },
        (LPARAM)&ctx);
    return ctx.found;
}

// THE REAL ADMIN WINDOW, as distinct from virule.exe's startup splash: a
// visible, unowned top-level window titled "VIRULE Admin" that is not a
// "#32770" dialog (the host's error boxes share the caption) and whose
// process is ViruleAdminHost.exe inside the managed directory. The same
// match virule.exe uses to focus a running Admin (v2_mvp cli/main.cpp
// find_admin_window), plus this client's managed-directory rule.
constexpr wchar_t kAdminWindowTitle[] = L"VIRULE Admin";

inline HWND find_real_admin_window() {
    const std::wstring prefix = managed_admin_prefix();
    if (prefix.empty()) return nullptr;

    struct Ctx { const std::wstring* prefix; HWND found; };
    Ctx ctx{ &prefix, nullptr };
    EnumWindows(
        [](HWND hwnd, LPARAM lp) -> BOOL {
            auto* ctx = (Ctx*)lp;
            if (!IsWindowVisible(hwnd)) return TRUE;
            if (GetWindow(hwnd, GW_OWNER) != nullptr) return TRUE;
            wchar_t title[64] = {};
            GetWindowTextW(hwnd, title, 64);
            if (wcscmp(title, kAdminWindowTitle) != 0) return TRUE;
            wchar_t cls[64] = {};
            GetClassNameW(hwnd, cls, 64);
            if (wcscmp(cls, L"#32770") == 0) return TRUE;
            const std::wstring image = window_process_image(hwnd);
            if (image.empty() || image.rfind(*ctx->prefix, 0) != 0) return TRUE;
            const size_t slash = image.find_last_of(L'\\');
            const std::wstring base =
                slash == std::wstring::npos ? image : image.substr(slash + 1);
            if (base != L"viruleadminhost.exe") return TRUE;
            ctx->found = hwnd;
            return FALSE;
        },
        (LPARAM)&ctx);
    return ctx.found;
}

// Bring the running managed Admin's window to the front (best effort).
inline void focus_running_admin() {
    HWND hwnd = find_running_admin_window();
    if (hwnd == nullptr) return;
    if (IsIconic(hwnd)) ShowWindow(hwnd, SW_RESTORE);
    SetForegroundWindow(hwnd);
}

// IS A DESKTOP SESSION UP OR STARTING (2026-12-07)? A managed virule.exe
// (the launcher stays alive for the whole Desktop session, splash first)
// or a visible managed window. Not the same question as admin_running():
// a WINDOWLESS managed process (the headless `--resume-delivery` host the
// Client or a closing Desktop starts to finish a delivery stage, or a
// closing host's backup flush) is no Desktop session, and an Open against
// it must launch the Desktop, never "focus" a window that does not exist.
// The headless host takes no singleton, so the launch does not disturb it.
inline bool desktop_session_present() {
    if (find_running_admin_window() != nullptr) return true;
    const std::wstring prefix = managed_admin_prefix();
    if (prefix.empty()) return false;
    bool found = false;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snap, &entry)) {
        do {
            if (_wcsicmp(entry.szExeFile, L"virule.exe") != 0) continue;
            HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                                      entry.th32ProcessID);
            if (!proc) continue;
            wchar_t image[MAX_PATH * 2] = {};
            DWORD n = (DWORD)(sizeof(image) / sizeof(image[0]));
            if (QueryFullProcessImageNameW(proc, 0, image, &n)) {
                std::wstring path(image, n);
                for (wchar_t& c : path) c = (wchar_t)towlower(c);
                if (path.rfind(prefix, 0) == 0) found = true;
            }
            CloseHandle(proc);
        } while (!found && Process32NextW(snap, &entry));
    }
    CloseHandle(snap);
    return found;
}

// THE LAST HOP'S PROOF (dead-air fix 2026-09-10). Every handoff in this
// client retires its surface only once the NEXT surface is demonstrably
// visible; the final hop, the Admin launch, used to retire the card on
// process existence (CreateProcess returned, or the 8 s launch watch
// passed), which on a slow machine left the user looking at nothing for
// the Admin's whole startup. This waits, bounded, for a managed-Admin
// top-level window to be VISIBLE: virule.exe's own startup splash or the
// Admin window itself, whichever paints first (both are VIRULE surfaces,
// and the splash hands over to the Admin window on its own). True = one
// is visible. False = no managed process is running at all (the launch
// failed; its own recovery owns the surface, and there is nothing to wait
// for), or the bound expired with a live process and still no window
// (the card closes anyway: a launch that has run this long with nothing
// on screen is the launch recovery's problem, never a reason to hold a
// card forever). The bound is a success-side wait and deliberately
// separate from launch_admin_watched's 8 s FAILURE detector: lengthening
// that one would only delay real failure recovery.
constexpr unsigned long long kAdminWindowWaitMs = 90ull * 1000ull;

inline bool wait_for_admin_window(unsigned long long wait_ms = kAdminWindowWaitMs) {
    const ULONGLONG deadline = GetTickCount64() + wait_ms;
    for (;;) {
        if (find_running_admin_window() != nullptr) return true;
        if (!admin_running()) return false;
        if (GetTickCount64() >= deadline) {
            log::client("admin: no visible window after the bounded wait; retiring the card");
            return false;
        }
        bridge::touch_activity();
        Sleep(250);
    }
}

// ---- retiring a card into the Admin surface (splash-handoff fix, 2026-09-10) ----
//
// WHAT WENT WRONG. wait_for_admin_window proves the next surface EXISTS
// (WS_VISIBLE). It cannot prove the user SEES it, and on the install path
// the act of closing the card is what hid it: the card is the FOREGROUND
// window, virule.exe's splash is a non-activating tool window at the same
// rectangle, and destroying the active card makes Windows activate the
// previous window, the browser, which is raised above the splash. The user
// saw "Finishing up…", then the browser, then the Admin: dead air for the
// Admin's whole first-run startup (audit
// SPLASH_HANDOFF_AND_PERMISSION_COPY_AUDIT_2026-09-10, scenario card-wait).
//
// THE RULE. A VIRULE surface never retires merely because its successor
// has WS_VISIBLE. The successor must actually be presented to the user at
// the retiring surface's position, or the current surface stays until a
// later successor genuinely is. So, in order:
//   1. the next surface exists (wait_for_admin_window, unchanged);
//   2. while the card still exists and still owns the foreground, hand the
//      foreground to that surface (SetForegroundWindow; the client IS the
//      foreground process, so Windows permits it);
//   3. confirm the handoff by what is presented: the card no longer owns
//      the foreground, AND GetForegroundWindow is a managed-directory
//      window or the root window under the card's centre belongs to a
//      managed-directory process. Short and bounded, never a fixed delay:
//      it returns the instant that holds;
//   4. only then close the card. Destroying a no-longer-active window
//      transfers activation to nothing, so the splash stays on top;
//   5. if the handoff is refused (some machine's foreground lock), the card
//      does NOT close: "Finishing up…" holds until the REAL Admin window is
//      visible (the splash is skipped, never shown behind the browser),
//      hands the foreground to it the same way, then closes. The bound
//      stays the existing 90 s from entry; a launch whose managed process
//      dies still releases the card to the recovery exactly as before.
//
// Is the handoff confirmed: "would the user still see VIRULE here if the
// card vanished right now". Two conditions, both required:
//   - the card no longer owns the foreground. Destroying the ACTIVE window
//     is what re-activates another one (the browser) above the splash, so
//     while the card is still active no presentation check can be trusted
//     (on Windows 10 the splash lands above the card, so WindowFromPoint
//     already answers "splash" before the transfer; closing then would
//     still bring the browser up);
//   - a managed-directory window is what is presented: it is the
//     foreground window, or it is the root window under the card's centre.
// Occlusion-aware, so it answers what the user sees, not what exists.
inline bool admin_surface_presented_at(HWND card, const std::wstring& prefix) {
    HWND fg = GetForegroundWindow();
    if (card != nullptr && fg == card) return false;
    if (is_managed_admin_window(fg, prefix)) return true;
    RECT rc{};
    if (card == nullptr || !GetWindowRect(card, &rc)) return false;
    const POINT centre{ (rc.left + rc.right) / 2, (rc.top + rc.bottom) / 2 };
    HWND at = WindowFromPoint(centre);
    if (at == nullptr) return false;
    if (HWND root = GetAncestor(at, GA_ROOT)) at = root;
    return is_managed_admin_window(at, prefix);
}

// Hand the foreground from the card to `next` and confirm it. Activation
// lands asynchronously (the harness measured SetForegroundWindow returning
// 1 with the foreground still on the card, and the switch a few ms later),
// so the call is re-issued while the short confirmation window runs and
// the card still owns the foreground. True the moment a VIRULE surface is
// confirmed presented; false when the bound passes without it.
constexpr unsigned long long kForegroundHandoffConfirmMs = 1500;

inline bool hand_foreground_to(HWND card, HWND next, const std::wstring& prefix) {
    const ULONGLONG deadline = GetTickCount64() + kForegroundHandoffConfirmMs;
    ULONGLONG next_attempt = 0;
    for (;;) {
        if (next == nullptr || !IsWindow(next)) return false;
        if (admin_surface_presented_at(card, prefix)) return true;
        const ULONGLONG now = GetTickCount64();
        if (now >= deadline) return false;
        if (now >= next_attempt && card != nullptr && GetForegroundWindow() == card) {
            if (IsIconic(next)) ShowWindow(next, SW_RESTORE);
            SetForegroundWindow(next);
            next_attempt = now + 250;
        }
        Sleep(30);
    }
}

// THE ONE RETIREMENT PATH for every client card that ends in an Admin
// launch (takeover continuations, the "Updating…" cards of Settings and
// the launch handoff). Replaces every `wait_for_admin_window(); close();`
// pair. No-op with no card on screen. True = the card retired into a
// confirmed VIRULE surface; false = it closed for one of the pre-existing
// reasons (no managed process, bound expired) or nothing was there.
inline bool retire_card_into_admin_surface() {
    if (!result_card::is_visible()) return false;
    const ULONGLONG deadline = GetTickCount64() + kAdminWindowWaitMs;

    // 1. The next surface exists.
    if (!wait_for_admin_window()) {
        // No managed process at all (the launch failed; its recovery owns
        // the surface), or the bound expired with a live process and no
        // window: exactly as before, the card closes.
        result_card::close();
        return false;
    }
    HWND card = result_card::hwnd();
    if (card == nullptr) return false;
    const std::wstring prefix = managed_admin_prefix();

    // 2 + 3 + 4. Hand the foreground over, confirm what is presented, close.
    if (hand_foreground_to(card, find_running_admin_window(), prefix)) {
        log::client("admin: next VIRULE surface confirmed on top; retiring the card");
        result_card::close();
        return true;
    }

    // 5. Refused: hold this card until the REAL Admin window is visible.
    log::client("admin: foreground handoff to the next surface was not confirmed; "
                "holding the card until the Admin window is visible");
    for (;;) {
        if (!result_card::is_visible()) return false;
        if (HWND admin = find_real_admin_window()) {
            const bool ok = hand_foreground_to(card, admin, prefix);
            log::client(ok ? "admin: Admin window confirmed on top; retiring the card"
                           : "admin: Admin window visible; retiring the card without a "
                             "confirmed foreground handoff");
            result_card::close();
            return ok;
        }
        if (!admin_running()) {
            log::client("admin: no managed process while holding the card; retiring it");
            result_card::close();
            return false;
        }
        if (GetTickCount64() >= deadline) {
            log::client("admin: no Admin window after the bounded hold; retiring the card");
            result_card::close();
            return false;
        }
        bridge::touch_activity();
        Sleep(250);
    }
}

// GRACEFUL shutdown of the running managed Admin for an update: WM_CLOSE
// to its top-level window (exactly the user's own close button; never
// TerminateProcess, never any unrelated process), then wait for every
// managed-directory process to exit. One repeat close request midway
// covers a message that was swallowed while the window was busy. False =
// the Admin refused or timed out; NOTHING was changed and the caller
// answers admin_running.
inline bool close_running_admin(unsigned long long wait_ms) {
    HWND hwnd = find_running_admin_window();
    if (hwnd != nullptr) PostMessageW(hwnd, WM_CLOSE, 0, 0);
    const ULONGLONG deadline = GetTickCount64() + wait_ms;
    bool reposted = false;
    for (;;) {
        if (!admin_running()) return true;
        const ULONGLONG now = GetTickCount64();
        if (now >= deadline) return false;
        if (!reposted && deadline - now < wait_ms / 2) {
            if (HWND again = find_running_admin_window()) {
                PostMessageW(again, WM_CLOSE, 0, 0);
            }
            reposted = true;
        }
        Sleep(500);
    }
}

// Launch the INSTALLED Admin, and only it. Not a process-launch surface:
// the path is derived, never received. IDEMPOTENT BY DESIGN: the Admin also
// enforces single instance itself, but this side never knowingly launches a
// second copy - a running Admin is focused instead, and a launch already in
// flight (process not yet visible) is not repeated. "Open VIRULE" clicked
// twenty times still means one Admin.
inline std::atomic<unsigned long long> g_last_admin_launch_tick{ 0 };

inline bool open_installed_admin() {
    if (!admin_installed()) return false;
    if (desktop_session_present()) {
        focus_running_admin();
        log::client("admin: already running; focused existing window");
        return true;
    }
    // A just-launched Admin takes a moment to show up in the process scan;
    // treat a repeat inside that window as the same open, not a new one.
    const unsigned long long last = g_last_admin_launch_tick.load();
    const unsigned long long now = GetTickCount64();
    if (last != 0 && now - last < 10000) {
        log::client("admin: launch already in flight; not launching again");
        return true;
    }
    g_last_admin_launch_tick.store(now);
    const auto exe = paths::installed_admin_exe();
    const auto dir = paths::admin_install_dir();
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::wstring cmd = L"\"" + exe.wstring() + L"\"";
    if (!CreateProcessW(exe.wstring().c_str(), cmd.data(), nullptr, nullptr,
                        FALSE, 0, nullptr, dir.wstring().c_str(), &si, &pi)) {
        log::client("admin: launch failed");
        return false;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    log::client("admin: launched installed virule.exe");
    // Running just flipped: tell every open page now (the 1s watcher is
    // the backstop). "Open" becomes "Currently open" without a 15s wait.
    bridge::push_lifecycle_status();
    return true;
}

// ---- Admin relaunch recovery (audit M15, P2 pass 2026-09-04) ----
// After an update (or a launch handoff) the client owes the user a
// VISIBLE Admin. A relaunch used to be fire-and-forget: a virule.exe that
// failed to start, or died before its interface appeared, was one log
// line and a user staring at nothing. These primitives make every
// update-path launch WATCHED and bounded: one automatic retry, then a
// small client-owned failure surface whose Try again retries ONLY the
// launch (the installed Admin is intact and is never re-downloaded for a
// launch problem).

// One watched launch attempt. True = the Admin demonstrably came up (a
// managed-Admin top-level window is visible, its process is alive past
// the watch window, or a managed-directory process is running). False =
// the launch concretely failed; `why` names it.
//
// The 8 s watch is a FAILURE detector (audit M15), not a success delay:
// a visible VIRULE surface (virule.exe's startup splash or the Admin
// window) is positive proof the launch succeeded, so the watch ends the
// moment one appears (audit 2026-09-10: it used to run its full 8 s in
// front of an already-open Admin, holding "Finishing up..." for the
// remainder). A launch that produces no window still burns the full 8 s
// exactly as before, and "exited before the Admin appeared" still requires
// the process to die with no window.
inline bool launch_admin_watched(std::string& why) {
    why.clear();
    if (!admin_installed()) {
        why = "no managed Admin installation";
        return false;
    }
    if (desktop_session_present()) {
        focus_running_admin();
        return true;
    }
    g_last_admin_launch_tick.store(GetTickCount64());
    const auto exe = paths::installed_admin_exe();
    const auto dir = paths::admin_install_dir();
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::wstring cmd = L"\"" + exe.wstring() + L"\"";
    if (!CreateProcessW(exe.wstring().c_str(), cmd.data(), nullptr, nullptr,
                        FALSE, 0, nullptr, dir.wstring().c_str(), &si, &pi)) {
        why = "CreateProcess failed, error=" + std::to_string(GetLastError());
        g_last_admin_launch_tick.store(0);
        return false;
    }
    CloseHandle(pi.hThread);
    bridge::push_lifecycle_status();
    // The launched virule.exe stays alive for the whole Admin session (it
    // waits on the CEF host), so a quick exit IS a failed launch unless
    // another managed process is carrying the session by then.
    bool ok = true;
    DWORD exit_code = 0;
    const ULONGLONG deadline = GetTickCount64() + 8000;
    for (;;) {
        const DWORD waited = WaitForSingleObject(pi.hProcess, 500);
        if (waited == WAIT_OBJECT_0) {
            GetExitCodeProcess(pi.hProcess, &exit_code);
            ok = desktop_session_present();
            if (!ok) {
                why = "virule.exe exited (code " + std::to_string(exit_code) +
                      ") before the Admin appeared";
                g_last_admin_launch_tick.store(0);
            }
            break;
        }
        if (find_running_admin_window() != nullptr) break; // demonstrably up
        if (GetTickCount64() >= deadline) break; // still alive: healthy
        bridge::touch_activity();
    }
    CloseHandle(pi.hProcess);
    if (ok) log::client("admin: launched installed virule.exe");
    return ok;
}

// The bounded recovery around it: verify, one automatic retry after a
// short delay, then the client-owned failure card. Try again on the card
// retries only the launch; dismissing it ends the recovery with the
// installation intact (Settings, the site and the desktop shortcut all
// remain normal ways back in). Never an automatic retry loop.
inline void launch_admin_with_recovery() {
    std::string why;
    if (launch_admin_watched(why)) return;
    log::client("admin: relaunch failed (" + why + "); retrying once");
    Sleep(2000);
    std::string why2;
    if (launch_admin_watched(why2)) {
        log::client("admin: relaunch retry succeeded");
        return;
    }
    log::client("admin: relaunch retry failed (" + why2 +
                "); recovery card shown (Try again)");
    // A live Working card ("Updating…") owns the surface and show_action
    // would no-op against it: resolve it in place. The card window appears
    // asynchronously; wait for it before the loop reads visibility, or a
    // slow paint is mistaken for a dismissal.
    auto show_failure_card = []() {
        if (result_card::is_working_visible()) {
            result_card::update_to_action("Something went wrong.", "Try again");
        } else {
            result_card::show_action("Something went wrong.", "Try again");
        }
        for (int i = 0; i < 20 && !result_card::is_visible(); ++i) Sleep(100);
    };
    show_failure_card();
    for (;;) {
        // Clicking the action closes the card and raises the flag: consume
        // the flag BEFORE reading visibility, or every click reads as a
        // dismissal (the uninstall helper's loop learned the same order).
        if (result_card::take_action_clicked()) {
            result_card::wait_closed(3000); // reap the clicked card's thread
            std::string why3;
            if (launch_admin_watched(why3)) {
                log::client("admin: relaunch recovered by user retry");
                return;
            }
            log::client("admin: user retry failed (" + why3 + ")");
            show_failure_card();
        }
        if (!result_card::is_visible()) {
            log::client("admin: relaunch recovery dismissed; installation intact");
            return;
        }
        bridge::touch_activity(); // a live recovery surface is not idle
        Sleep(250);
    }
}

// ---- the manifest ----

struct Manifest {
    std::string version;
    std::string url;
    std::string sha256;
    long long size = 0;
    // The Client this Admin release needs (`minimumClientVersion`; "" =
    // none named) and whether THIS client is older than it (0.9.15: the
    // manifest is still read and the approved version still known; the
    // pipeline is what refuses an Admin this client cannot serve).
    std::string minimum_client;
    bool client_too_old = false;
    // The versions an OPERATOR ROLLBACK withdrew (admin_version.hpp
    // parse_withdrawn; empty for every forward release and for a list that
    // cannot be read exactly).
    std::vector<std::string> withdrawn;
};

inline bool is_hex64(const std::string& s) {
    if (s.size() != 64) return false;
    for (const char c : s) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok) return false;
    }
    return true;
}

// The version grammar, the SemVer ordering and THE ONE DESKTOP UPDATE RULE
// (update_wanted, with the operator rollback's `withdrawn` list) live in
// client/admin_version.hpp, pure and unit-tested (tests/admin_version).

// This installation's check-in for the manifest request
// (shared/usage_checkin.hpp): its identity and minimal state always, plus
// the Admin's sealed usage batches for THIS environment when there are any.
// The machine identity is the existing shared credential; when none exists
// yet (the Admin has never run here) the client creates it exactly as the
// QA redemption does, recording the provenance a full uninstall relies on.
// An empty body means the identity is unavailable: the check is a plain GET.
//
// A SANDBOXED CLIENT NEVER CHECKS IN TO THE REAL SERVICE. Test harnesses run
// this exe with LOCALAPPDATA pointed at a throwaway tree (the same
// condition the machine-registration guard uses, paths::environment_redirected).
// Such a run must not mint an identity and put a throwaway installation on
// record with VIRULE. It checks in only when the harness has also pointed
// it at its own manifest server (--admin-manifest-url=).
inline bool checkin_suppressed() {
    return g_manifest_override.empty() && paths::environment_redirected();
}

inline usage_checkin::Pending pending_usage() {
    if (checkin_suppressed()) return {};
    bool created = false;
    (void)machine_identity::ensure(created);
    if (created) state::mark_created_dev_machine_cred();
    usage_checkin::Identity id;
    id.public_key_hex = machine_identity::public_key_hex();
    if (id.public_key_hex.empty()) return {};
    id.install_id = machine_identity::install_id();
    id.sign_hex = [](const std::string& m) { return machine_identity::sign_hex(m); };
    usage_checkin::Install install;
    install.client_version = VIRULE_CLIENT_VERSION_STRING;
    if (admin_installed()) install.admin_version = authoritative_admin_version();
    install.previous_key = usage_checkin::load_checked_key(paths::checkin_state_file());
    return usage_checkin::prepare(paths::usage_spool_dir(), env::kStaging, id,
                                  virule::core::utc_timestamp_rfc3339(), install);
}

// Fetch and validate the approved manifest. The exchange itself, including
// the pending usage batches that ride it, is shared/manifest_request.hpp.
//
// `scheduled` = this is the quiet startup/periodic check; it only decides
// whether a connectivity failure counts toward the update-health record
// (shared/update_health.hpp), which every call updates.
inline bool fetch_manifest(Manifest& out, std::string& why, bool scheduled = false) {
    const bool dev = !g_manifest_override.empty();
    http::Url u;
    if (dev) {
        if (!http::parse_url(g_manifest_override, u)) {
            why = "unparseable --admin-manifest-url";
            return false;
        }
    } else {
        u.secure = true;
        u.host = kManifestHost;
        u.port = 443; // WinHTTP's INTERNET_DEFAULT_HTTPS_PORT (no WinHTTP header here since libcurl)
        u.path = kManifestPath;
    }
    // The check-in must never cost the update check anything: a spool or
    // identity problem means a plain GET.
    usage_checkin::Pending pending;
    try {
        pending = pending_usage();
    } catch (...) {
        pending = {};
    }
    const manifest_request::Result r =
        manifest_request::run(u, kMaxManifestBytes, pending);
    if (r.delivered > 0) {
        log::client("admin: update check delivered " +
                    std::to_string(r.delivered) + " usage batch(es)");
    }
    if (r.seen) usage_checkin::note_seen(paths::checkin_state_file(), pending);
    update_health::record(paths::update_health_file(), (long long)time(nullptr),
                          r.reached, scheduled);
    if (!r.answered) {
        why = "manifest fetch failed, status=" + std::to_string(r.status);
        return false;
    }
    const std::string& body = r.body;
    if (!json_scan::find_string_in(body, 0, body.size(), "version", out.version) ||
        !is_version_grammar(out.version)) {
        why = "manifest version missing or malformed";
        return false;
    }
    // The dev seam relaxes ONLY the repository pin; grammar and the hash
    // gate hold exactly as in production.
    if (!json_scan::find_string_in(body, 0, body.size(), "url", out.url) ||
        out.url.empty() || out.url.size() > 512 ||
        (!dev && out.url.rfind(kPackageUrlPrefix, 0) != 0)) {
        why = std::string("manifest url missing or not under ") + kPackageUrlPrefix;
        return false;
    }
    if (!json_scan::find_string_in(body, 0, body.size(), "sha256", out.sha256)) {
        why = "manifest sha256 missing";
        return false;
    }
    for (auto& c : out.sha256) {
        if (c >= 'A' && c <= 'F') c = (char)(c - 'A' + 'a');
    }
    if (!is_hex64(out.sha256)) {
        why = "manifest sha256 is not 64 hex digits";
        return false;
    }
    if (!json_scan::find_number_in(body, 0, body.size(), "size", out.size) ||
        out.size <= 0 || (unsigned long long)out.size > kMaxPackageBytes) {
        why = "manifest size missing or out of bounds";
        return false;
    }
    // THE OPERATOR ROLLBACK'S WITHDRAWN VERSIONS (owner ruling 2026-11-13):
    // read strictly; an unreadable list withdraws nothing.
    out.withdrawn = parse_withdrawn(body);
    // THE CLIENT THE ADMIN NEEDS (0.9.15): read, never a reason to refuse
    // the manifest here. An older client still learns the approved Admin
    // version; what it cannot do is INSTALL that Admin (run_pipeline), and
    // the requirement is what makes it update itself first.
    out.minimum_client.clear();
    out.client_too_old = false;
    std::string minimum;
    const bool has_minimum = json_scan::find_string_in(body, 0, body.size(), "minimumClientVersion", minimum);
    // (The signed message names each field exactly as served:
    // manifest_signature admin_fields_as_read, the same scanner as above.)
    // THE SIGNED MANIFEST (VIRULE/docs/specs/post-quantum-cryptography.md
    // section 7; shared/manifest_signature.hpp): every field read above is
    // inside the hybrid-signed message, the serial is never lower than the
    // highest this Client accepted, and a refusal is this function's
    // ordinary failure. The --admin-manifest-url seam does not relax it.
    {
        namespace ms = manifest_signature;
        const ms::AdminFields f = ms::admin_fields_as_read(body, out.withdrawn);
        const ms::Outcome signed_by = ms::accept_manifest(ms::Kind::Admin, ms::serial_file(ms::Kind::Admin), body,
                                                          ms::admin_rest(f));
        if (!signed_by.accepted) {
            why = signed_by.why;
            return false;
        }
        if (!signed_by.floor_saved) {
            log::client("admin: the accepted manifest serial could not be recorded");
        }
    }
    if (has_minimum) {
        long long need[3] = {};
        if (parse_version_triple(minimum, need)) {
            out.minimum_client = minimum;
            const long long have[3] = { VIRULE_CLIENT_VERSION_MAJOR,
                                        VIRULE_CLIENT_VERSION_MINOR,
                                        VIRULE_CLIENT_VERSION_PATCH };
            for (int i = 0; i < 3; ++i) {
                if (have[i] > need[i]) break;
                if (have[i] < need[i]) {
                    out.client_too_old = true;
                    break;
                }
            }
        }
    }
    return true;
}

// The requirement as last read, and whether this client meets it.
inline void note_client_requirement(const Manifest& m) {
    bool ask = false;
    {
        std::lock_guard<std::mutex> lock(g_required_client_mutex);
        g_required_client = m.minimum_client;
        if (m.client_too_old && g_client_update_asked_for != m.minimum_client) {
            g_client_update_asked_for = m.minimum_client;
            ask = true;
        }
    }
    if (ask) {
        log::client("admin: the approved Admin " + m.version + " needs client " + m.minimum_client +
                    "; this is " VIRULE_CLIENT_VERSION_STRING ", checking for the client's own update now");
        if (g_on_user_operation) g_on_user_operation();
    }
}

// The one decision for a manifest this client cannot serve: record the
// request for the new client and ask for the self-update now, unless THIS
// client already recorded it (its swap did not happen): then the update
// fails visibly and stays offered. Returns the wire state.
inline std::string client_update_first(const Manifest& manifest, bool shortcut, bool native_feedback,
                                       bool launch_after, const std::function<void()>& on_failed) {
    const PendingAdminUpdate prior = load_pending_admin_update();
    if (prior.present && prior.recorded_by == VIRULE_CLIENT_VERSION_STRING &&
        (long long)time(nullptr) - prior.requested_utc < kPendingAdminUpdateMaxAgeS) {
        log::client("admin: the approved Admin " + manifest.version + " needs client " + manifest.minimum_client +
                    " and this client's own update did not happen; the update fails and stays offered");
        clear_pending_admin_update();
        if (on_failed) on_failed();
        return "failed";
    }
    if (!save_pending_admin_update(shortcut, native_feedback, launch_after,
                                   g_from_page_requested.load())) {
        log::client("admin: the pending Admin update could not be recorded");
        if (on_failed) on_failed();
        return "failed";
    }
    log::client("admin: the approved Admin " + manifest.version + " needs client " + manifest.minimum_client +
                "; this client (" VIRULE_CLIENT_VERSION_STRING ") updates itself first and the new client runs the Admin update");
    if (g_on_client_update_required) g_on_client_update_required();
    return "client_update";
}


// ---- the silent Admin update check ----
// AUTOMATIC CHECKING, USER-INITIATED INSTALLING (owner spec 2026-09-03).
// The client is the one component that reads the approved manifest, so it
// caches the approved version here; the Admin's Settings page asks over a
// local control connection and owns no manifest logic. The SCHEDULED check
// runs whether or not a managed Admin exists, because it is also this
// installation's check-in (see refresh_update_check); an unscheduled ask
// never runs without one.

// A fresh explicit ask (Settings opening) tolerates a cache this old;
// beyond it the manifest is refetched.
constexpr unsigned long long kUpdateCheckFreshMs = 15ull * 60ull * 1000ull;
// The quiet periodic recheck while the client happens to be serving.
constexpr unsigned long long kUpdateCheckPeriodMs = 6ull * 60ull * 60ull * 1000ull;

inline std::mutex g_update_mutex;
inline std::string g_approved_version;             // "" = no answer yet
inline std::vector<std::string> g_approved_withdrawn; // the same answer's withdrawn list
inline unsigned long long g_update_check_tick = 0; // 0 = never attempted

// EVERY ANSWER THE MANIFEST GIVES IS THE CACHED ANSWER (0.9.33). The cached
// approved version and withdrawn list are replaced, and the freshness stamp
// renewed, by every successful manifest fetch: the quiet check below AND the
// install/update operation's own fetches (run, run_pipeline). Before 0.9.33
// only the quiet check wrote the cache, which forward releases never noticed
// (the version just installed is never older than a cached one), but an
// operator rollback did: the update installed the restored release while the
// cache still named the withdrawn newer one, so the relaunched Desktop's
// launch check claimed that version and handed the launch straight back (the
// Desktop never appeared and the Try again card showed; found by the staging
// rollback rehearsal of 2026-11-13).
inline void remember_manifest(const Manifest& manifest) {
    std::lock_guard<std::mutex> lock(g_update_mutex);
    if (g_approved_version != manifest.version) {
        log::client("admin: update check: approved version " + manifest.version);
    }
    if (g_approved_withdrawn != manifest.withdrawn && !manifest.withdrawn.empty()) {
        std::string list;
        for (const auto& w : manifest.withdrawn) list += (list.empty() ? "" : ", ") + w;
        log::client("admin: update check: withdrawn by an operator rollback: " + list);
    }
    g_approved_version = manifest.version;
    g_approved_withdrawn = manifest.withdrawn;
    g_update_check_tick = GetTickCount64();
}

// Refresh the cached approved version when the cache is older than
// `fresh_ms`. The attempt instant is stamped up front so a failing network
// can never turn the quiet check into a hammer.
// `scheduled` marks the quiet startup/periodic check (see fetch_manifest).
//
// THE SCHEDULED CHECK RUNS WITH OR WITHOUT A MANAGED ADMIN (owner spec
// 2026-10-01): it is also this installation's check-in, and a running
// client must be on record even if the Admin is never installed or opened.
// Without an Admin the manifest answer is simply unused (every update
// claim below still requires an installed Admin). Unscheduled callers (the
// Admin's own asks) keep the old rule: no Admin, no request.
// A sandboxed run (checkin_suppressed) has nothing to check in, so it keeps
// the old rule too.
inline void refresh_update_check(unsigned long long fresh_ms, bool scheduled = false) {
    if (!admin_installed() && (!scheduled || checkin_suppressed())) return;
    {
        std::lock_guard<std::mutex> lock(g_update_mutex);
        const unsigned long long now = GetTickCount64();
        if (g_update_check_tick != 0 && now - g_update_check_tick < fresh_ms) {
            return;
        }
        g_update_check_tick = now;
    }
    Manifest manifest;
    std::string why;
    if (!fetch_manifest(manifest, why, scheduled)) {
        log::client("admin: update check failed: " + why);
        return;
    }
    note_client_requirement(manifest);
    remember_manifest(manifest);
}

// The cached approved version and its withdrawn list, read together.
inline void approved_snapshot(std::string& approved, std::vector<std::string>& withdrawn) {
    std::lock_guard<std::mutex> lock(g_update_mutex);
    approved = g_approved_version;
    withdrawn = g_approved_withdrawn;
}

// THE LAUNCH-TIME LOOP BREAKER, PERSISTED (2026-09-04; hardened by the P2
// pass, audit M2). A failed launch-time update falls open into launching
// the current Admin; that Admin sees the same approved update at startup
// and hands the launch straight back, so without memory the pair loops
// forever (observed live: alpha.15 -> alpha.16, one 322MB download every
// ~30 seconds). The terminator sits at the CLAIM: while the hold lasts,
// admin_update_check answers update:false for that exact version, so a
// relaunched Admin simply launches normally.
//
// The hold is ONE persisted record in state.json ({version, failed_utc,
// until_utc}) with TWO windows read from it:
//
//   - the CLAIM-SUPPRESSION window (90s, every caller): outlives the
//     fallback relaunch's own startup check, which is all the loop
//     breaker itself needs, and never hides the Settings Update answer
//     for long;
//   - the LAUNCH-RETRY window (6h, only callers that declare
//     context:"launch": the managed virule.exe's update-on-launch check,
//     and the launch handoff's own gate): a persistently failing package
//     is not re-downloaded on every fresh VIRULE launch. Passive holds
//     only; the user's explicit Update (Settings after the 90s window,
//     the virule.app button always) still gets a real attempt.
//
// Because the record persists, a client death right after the failure no
// longer forfeits the hold (the audit's M2). Never a stale block: the
// hold names ONE exact version (a newer approved version is never held),
// a successful install/update clears it, and startup housekeeping clears
// a record that is expired, malformed, or moot because the installed
// version IS the held one. (Not "the installed version is newer": under an
// operator rollback the held version is OLDER than the installed one, and the
// withdrawn list is unknown at startup, so that test would clear a rollback's
// hold at every start and reopen the re-download loop.)
inline std::string g_hold_version;      // under g_update_mutex ("" = none)
inline long long g_hold_failed_utc = 0; //   mirrors state.json
inline long long g_hold_until_utc = 0;
constexpr long long kHoldClaimSuppressS = 90;
constexpr long long kHoldLaunchRetryS = 6ll * 60ll * 60ll;

inline void persist_hold_locked() {
    (void)state::update([](state::State& s) {
        s.admin_hold_version = g_hold_version;
        s.admin_hold_failed_utc = g_hold_failed_utc;
        s.admin_hold_until_utc = g_hold_until_utc;
        return true;
    });
}

inline bool launch_update_on_hold(const std::string& approved,
                                  bool launch_context) {
    std::lock_guard<std::mutex> lock(g_update_mutex);
    if (approved.empty() || g_hold_version != approved) return false;
    const long long now = (long long)time(nullptr);
    if (g_hold_failed_utc > now + 300) {
        // A failure stamped in the future is clock damage, not a hold.
        return false;
    }
    if (now - g_hold_failed_utc < kHoldClaimSuppressS) return true;
    return launch_context && now < g_hold_until_utc;
}

inline void set_launch_update_hold(const std::string& approved) {
    std::lock_guard<std::mutex> lock(g_update_mutex);
    g_hold_version = approved;
    g_hold_failed_utc = (long long)time(nullptr);
    g_hold_until_utc = g_hold_failed_utc + kHoldLaunchRetryS;
    persist_hold_locked();
    log::client("admin: launch-update failure hold recorded for " + approved);
}

inline void clear_launch_update_hold() {
    std::lock_guard<std::mutex> lock(g_update_mutex);
    if (g_hold_version.empty()) {
        // Still scrub a persisted record this process never loaded.
        auto s = state::load();
        if (s.admin_hold_version.empty()) return;
    }
    g_hold_version.clear();
    g_hold_failed_utc = 0;
    g_hold_until_utc = 0;
    persist_hold_locked();
}

// Startup housekeeping (the reconciliation-order contract in main.cpp):
// load the persisted hold into this process, dropping a record that can
// no longer mean anything - expired, malformed, stamped in the future, or
// moot because the installed Admin IS the held version.
inline void reconcile_launch_update_hold() {
    const auto s = state::load();
    if (s.admin_hold_version.empty()) return;
    const long long now = (long long)time(nullptr);
    const std::string installed = authoritative_admin_version();
    const bool malformed = !is_version_grammar(s.admin_hold_version) ||
                           s.admin_hold_failed_utc <= 0 ||
                           s.admin_hold_until_utc <= s.admin_hold_failed_utc;
    const bool expired = now >= s.admin_hold_until_utc;
    const bool future = s.admin_hold_failed_utc > now + 300;
    const bool moot = !installed.empty() && installed == s.admin_hold_version;
    if (malformed || expired || future || moot) {
        std::lock_guard<std::mutex> lock(g_update_mutex);
        g_hold_version.clear();
        g_hold_failed_utc = 0;
        g_hold_until_utc = 0;
        persist_hold_locked();
        log::client("admin: stale launch-update hold cleared (" +
                    s.admin_hold_version + ")");
        return;
    }
    std::lock_guard<std::mutex> lock(g_update_mutex);
    g_hold_version = s.admin_hold_version;
    g_hold_failed_utc = s.admin_hold_failed_utc;
    g_hold_until_utc = s.admin_hold_until_utc;
    log::client("admin: launch-update hold active for " + g_hold_version);
}

// The update_health answer for the bridge's local update_health message:
// whether the update service has been unreachable long enough for the Admin
// to show its passive notice. A read of the persisted record only; it never
// makes a request, so the Admin may ask freely.
inline std::string update_health_json() {
    const bool is_blocked = admin_installed() &&
        update_health::is_blocked(paths::update_health_file(), (long long)time(nullptr));
    return std::string("{\"type\":\"update_health\",\"blocked\":") +
           (is_blocked ? "true" : "false") + "}";
}

// The admin_update_status answer for the bridge's local
// admin_update_check message. `launch_context` = the caller declared
// {"context":"launch"} (a managed virule.exe's update-on-launch check):
// only those callers observe the long launch-retry hold window; everyone
// else (Settings, older Admins sending no context) sees only the short
// claim-suppression window.
// THE UPDATE CLAIM, alone (2026-10-22: admin_launch's no-update fallback
// asks it before showing anything). "update" is a CLAIM and requires a real
// comparison: both the installed version and the approved version must be
// known, and THE ONE RULE must hold (admin_version.hpp update_wanted: a
// genuine UPGRADE, or the installed version is exactly one an operator
// rollback withdrew; never any other move to an older version). Unknown
// installed version = no claim in either direction. A version whose launch-time transaction just
// failed is NOT claimed while the hold lasts (the loop breaker above).
// Refreshes the cached manifest check when stale (bounded).
inline bool update_claim(bool launch_context, bool& installed, std::string& admin_version, std::string& approved) {
    installed = admin_installed();
    admin_version.clear();
    if (installed) admin_version = authoritative_admin_version();
    if (installed) refresh_update_check(kUpdateCheckFreshMs);
    std::vector<std::string> withdrawn;
    approved_snapshot(approved, withdrawn);
    bool update = installed && update_wanted(approved, admin_version, withdrawn);
    if (update && launch_update_on_hold(approved, launch_context)) update = false;
    return update;
}

inline bool approved_update_available(bool launch_context) {
    bool installed = false;
    std::string admin_version, approved;
    return update_claim(launch_context, installed, admin_version, approved);
}

inline std::string update_status_json(bool launch_context) {
    bool installed = false;
    std::string admin_version, approved;
    const bool update = update_claim(launch_context, installed, admin_version, approved);
    std::string required;
    {
        std::lock_guard<std::mutex> lock(g_required_client_mutex);
        required = g_required_client;
    }
    std::string out = "{\"type\":\"admin_update_status\",\"installed\":";
    out += installed ? "true" : "false";
    out += ",\"admin_version\":\"" + json_scan::json_escape(admin_version) + "\"";
    out += ",\"approved_version\":\"" + json_scan::json_escape(approved) + "\"";
    out += ",\"update\":";
    out += update ? "true" : "false";
    // Additive (0.9.15): the Client the approved Admin needs, and this one.
    out += ",\"client_required\":\"" + json_scan::json_escape(required) + "\"";
    out += ",\"client_version\":\"" VIRULE_CLIENT_VERSION_STRING "\"";
    out += "}";
    return out;
}

// ---- extraction (miniz over a file-backed reader; nothing buffers the
// whole package in memory) ----

struct ZipFileReader {
    std::ifstream in;
};

inline size_t zip_read_callback(void* opaque, mz_uint64 file_ofs, void* buf,
                                size_t n) {
    auto* r = static_cast<ZipFileReader*>(opaque);
    r->in.clear();
    r->in.seekg((std::streamoff)file_ofs, std::ios::beg);
    if (!r->in) return 0;
    r->in.read(static_cast<char*>(buf), (std::streamsize)n);
    return (size_t)r->in.gcount();
}

struct ZipWriteSink {
    std::ofstream out;
    bool ok = true;
};

inline size_t zip_write_callback(void* opaque, mz_uint64, const void* buf,
                                 size_t n) {
    auto* sink = static_cast<ZipWriteSink*>(opaque);
    if (!sink->out.write(static_cast<const char*>(buf), (std::streamsize)n).good()) {
        sink->ok = false;
        return 0;
    }
    return n;
}

// Extract the verified package into `dst_dir`. Every entry name passes the
// one shared zip entry name rule (virule/core/zip_entry.hpp, the rule
// VIRULE Desktop's own extraction and the evaluation package use): no "."
// or ".." segment, no absolute, UNC or device path, no ':' anywhere (drive,
// drive-relative, stream), no forbidden character, trailing dot or space,
// or device name. Segment-wise reassembly (UTF-8), wide-path file IO
// throughout.
inline bool extract_package(const std::filesystem::path& zip_path,
                            const std::filesystem::path& dst_dir,
                            std::string& why) {
    std::error_code ec;
    const auto zip_size = std::filesystem::file_size(zip_path, ec);
    if (ec) {
        why = "package unreadable";
        return false;
    }
    ZipFileReader reader;
    reader.in.open(zip_path, std::ios::binary);
    if (!reader.in) {
        why = "package open failed";
        return false;
    }
    mz_zip_archive zip{};
    zip.m_pRead = zip_read_callback;
    zip.m_pIO_opaque = &reader;
    if (!mz_zip_reader_init(&zip, zip_size, 0)) {
        why = "zip open failed";
        return false;
    }
    bool ok = true;
    const mz_uint n = mz_zip_reader_get_num_files(&zip);
    for (mz_uint i = 0; i < n && ok; ++i) {
        mz_zip_archive_file_stat st{};
        if (!mz_zip_reader_file_stat(&zip, i, &st)) {
            why = "zip stat failed";
            ok = false;
            break;
        }
        const std::string name = st.m_filename;
        // Reject entries that escape the destination (zip-slip guard): the
        // one shared zip entry name rule (virule/core/zip_entry.hpp, audit
        // L-24, 2026-11-12). The rule this replaced looked only at the
        // FIRST segment for a drive, so "a/D:x" reassembled onto D:\.
        // A name that is not well-formed UTF-8 is refused too (the path
        // conversion throws on it; uncaught, that would end the Client).
        std::filesystem::path rel;
        bool safe = false;
        try {
            safe = virule::core::zip_entry::relative_path(name, rel);
        } catch (...) {
            safe = false;
        }
        if (!safe) {
            why = "zip entry escapes the destination: " + name;
            ok = false;
            break;
        }
        const std::filesystem::path out = dst_dir / rel;
        ec.clear();
        if (mz_zip_reader_is_file_a_directory(&zip, i)) {
            std::filesystem::create_directories(out, ec);
            continue;
        }
        std::filesystem::create_directories(out.parent_path(), ec);
        ZipWriteSink sink;
        sink.out.open(out, std::ios::binary | std::ios::trunc);
        if (!sink.out) {
            why = "zip extract open failed: " + name;
            ok = false;
            break;
        }
        if (!mz_zip_reader_extract_to_callback(&zip, i, zip_write_callback,
                                               &sink, 0) ||
            !sink.ok) {
            why = "zip extract failed: " + name;
            ok = false;
            break;
        }
        sink.out.close();
        if (!sink.out.good()) {
            why = "zip extract close failed: " + name;
            ok = false;
        }
    }
    mz_zip_reader_end(&zip);
    return ok;
}

// ---- desktop shortcut ----

// A normal Windows desktop shortcut to the installed Admin. Overwrites an
// existing VIRULE.lnk (idempotent). Never a shortcut to the client, Setup,
// or a development copy: the target is derived from the managed install.
inline bool create_desktop_shortcut() {
    const auto lnk = paths::desktop_shortcut();
    if (lnk.empty()) return false;
    const auto exe = paths::installed_admin_exe();
    const auto dir = paths::admin_install_dir();
    const HRESULT init = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    const bool uninit = SUCCEEDED(init);
    bool ok = false;
    IShellLinkW* link = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER,
                                   IID_IShellLinkW, (void**)&link))) {
        link->SetPath(exe.wstring().c_str());
        link->SetWorkingDirectory(dir.wstring().c_str());
        link->SetIconLocation(exe.wstring().c_str(), 0);
        link->SetDescription(L"VIRULE");
        IPersistFile* file = nullptr;
        if (SUCCEEDED(link->QueryInterface(IID_IPersistFile, (void**)&file))) {
            ok = SUCCEEDED(file->Save(lnk.wstring().c_str(), TRUE));
            file->Release();
        }
        link->Release();
    }
    if (uninit) CoUninitialize();
    return ok;
}

// ---- the install/update operation ----

// Wire states pushed to pages as {"type":"admin_result","state":...}.
//   installed      fresh install completed; the Admin was launched
//   updated        update completed
//   admin_running  the Admin is running; nothing was changed (close it and retry)
//   failed         any other failure; the technical reason is in the log
inline void broadcast_result(const std::string& state,
                             const std::string& version) {
    const std::string payload = "{\"type\":\"admin_result\",\"state\":\"" + state +
        "\",\"version\":\"" + json_scan::json_escape(version) + "\"}";
    bridge::broadcast_to_pages(payload);
}

inline void cleanup_staging() {
    std::error_code ec;
    std::filesystem::remove(paths::admin_download_zip(), ec);
    ec.clear();
    std::filesystem::remove_all(paths::admin_staging_dir(), ec);
}

inline bool rename_with_retries(const std::filesystem::path& from,
                                const std::filesystem::path& to) {
    for (int i = 0; i < 10; ++i) {
        std::error_code ec;
        std::filesystem::rename(from, to, ec);
        if (!ec) return true;
        Sleep(300);
    }
    return false;
}

// The verified staged pipeline body (manifest through placement). Runs on
// a worker thread; pushes its result to every connected page and finishes
// even when none is left. Returns the wire state ("installed" / "updated" /
// "admin_running" / "failed"). Callers own launching the Admin and any
// native lifecycle card (see run()).
inline std::string run_pipeline(bool shortcut, bool was_installed) {
    // UNINSTALL WINS: an explicit uninstall cancels this operation at the
    // next stage boundary; everything unwinds to the known-good install.
    auto cancelled = [&]() -> bool {
        if (!g_cancel.load()) return false;
        log::client("admin: operation cancelled (uninstall in progress)");
        cleanup_staging();
        broadcast_result("failed", "");
        return true;
    };

    // 1-2. The approved manifest.
    Manifest manifest;
    std::string why;
    if (!fetch_manifest(manifest, why)) {
        log::client("admin: manifest rejected: " + why);
        broadcast_result("failed", "");
        return "failed";
    }
    note_client_requirement(manifest);
    remember_manifest(manifest);
    // THE MANIFEST GATE (0.9.15): an Admin this client cannot serve is not
    // installed by this client (run() already decided this before closing
    // any Admin; this is the backstop for a manifest that changed between).
    if (manifest.client_too_old) {
        return client_update_first(manifest, shortcut, g_native_feedback_requested.load(),
                                   g_launch_after_requested.load(), [] { broadcast_result("failed", ""); });
    }
    log::client("admin: manifest version=" + manifest.version +
                " size=" + std::to_string(manifest.size) +
                " sha256=" + manifest.sha256 + http::tls_note());

    // Parse the package url (production: an https github.com asset, the
    // transport follows the CDN redirect under WinHTTP's policy; the dev
    // seam may point at a local server).
    http::Url package_url;
    {
        std::wstring wurl(manifest.url.begin(), manifest.url.end());
        if (!http::parse_url(wurl, package_url)) {
            log::client("admin: manifest url unparseable");
            broadcast_result("failed", "");
            return "failed";
        }
    }

    cleanup_staging();
    const auto zip_path = paths::admin_download_zip();
    const auto staging = paths::admin_staging_dir();
    const auto admin_dir = paths::admin_install_dir();
    const auto previous = paths::admin_previous_dir();
    std::error_code ec;
    std::filesystem::create_directories(paths::install_dir(), ec);

    if (cancelled()) return "failed";

    // 3. Streamed download, hashed on the way through, capped at the
    // manifest's declared size. The progress callback doubles as the
    // cancellation point: an uninstall aborts the transfer mid-stream.
    unsigned long status = 0;
    unsigned long long got_size = 0;
    std::string got_sha;
    bool downloaded = false;
    if (package_url.secure && package_url.port == 443) {
        downloaded = http::https_get_to_file(
            package_url.host.c_str(), package_url.path.c_str(),
            (unsigned long long)manifest.size, zip_path,
            status, got_size, got_sha,
            []() {
                bridge::touch_activity();
                return !g_cancel.load();
            });
    } else if (!g_manifest_override.empty()) {
        // Dev seam only (--admin-manifest-url against a local server): the
        // test package is small enough to buffer; the same exact-size and
        // exact-hash gates apply below.
        std::string payload;
        if (http::http_get(package_url.host.c_str(), package_url.port,
                           package_url.secure, package_url.path.c_str(),
                           (size_t)manifest.size, status, payload) &&
            status == 200) {
            std::ofstream out(zip_path, std::ios::binary | std::ios::trunc);
            if (out && out.write(payload.data(),
                                 (std::streamsize)payload.size()).good()) {
                got_size = payload.size();
                got_sha = verify_binary::sha256_hex(
                    reinterpret_cast<const unsigned char*>(payload.data()),
                    payload.size());
                downloaded = true;
            }
        }
    }
    if (!downloaded) {
        if (g_cancel.load()) {
            log::client("admin: package download aborted (uninstall in progress)");
        } else {
            log::client("admin: package download failed, status=" + std::to_string(status) +
                        http::tls_note());
        }
        cleanup_staging();
        broadcast_result("failed", "");
        return "failed";
    }

    // 4. Exact size, then exact SHA-256. Never waived.
    if (got_size != (unsigned long long)manifest.size) {
        log::client("admin: package size mismatch: got " + std::to_string(got_size));
        cleanup_staging();
        broadcast_result("failed", "");
        return "failed";
    }
    if (got_sha != manifest.sha256) {
        log::client("admin: package sha256 mismatch: " + got_sha);
        cleanup_staging();
        broadcast_result("failed", "");
        return "failed";
    }
    log::client("admin: package verified (" + std::to_string(got_size) + " bytes)");

    if (cancelled()) return "failed";

    // 5. Safe extraction into staging.
    std::filesystem::create_directories(staging, ec);
    if (!extract_package(zip_path, staging, why)) {
        log::client("admin: " + why);
        cleanup_staging();
        broadcast_result("failed", "");
        return "failed";
    }

    // 6. The staged tree must carry every required VIRULE-signed component,
    // validly signed by the VIRULE identity.
    for (const wchar_t* rel : kRequiredSigned) {
        const auto p = staging / rel;
        ec.clear();
        if (!std::filesystem::exists(p, ec) || ec) {
            log::client("admin: required signed file missing in package");
            cleanup_staging();
            broadcast_result("failed", "");
            return "failed";
        }
        if (kRequireAuthenticode && !g_dev_unsigned &&
            (!verify_binary::authenticode_valid(p) ||
             !verify_binary::signed_by(p, kExpectedSigner))) {
            log::client("admin: staged binary failed signature verification: " +
                        p.filename().string());
            cleanup_staging();
            broadcast_result("failed", "");
            return "failed";
        }
    }
    for (const wchar_t* rel : kSignedIfPresent) {
        const auto p = staging / rel;
        ec.clear();
        if (!std::filesystem::exists(p, ec) || ec) continue;
        if (kRequireAuthenticode && !g_dev_unsigned &&
            (!verify_binary::authenticode_valid(p) ||
             !verify_binary::signed_by(p, kExpectedSigner))) {
            log::client("admin: staged binary failed signature verification: " +
                        p.filename().string());
            cleanup_staging();
            broadcast_result("failed", "");
            return "failed";
        }
    }
    for (const wchar_t* rel : kRequiredFiles) {
        const auto p = staging / rel;
        ec.clear();
        if (!std::filesystem::exists(p, ec) || ec) {
            log::client("admin: required file missing in package: " +
                        p.filename().string());
            cleanup_staging();
            broadcast_result("failed", "");
            return "failed";
        }
    }
    log::client("admin: staged tree verified (Authenticode + signer identity + required files)");

    // 6b. The installed-version metadata rides the staging tree, so the
    // atomic placement below makes version and binaries inseparable (the
    // authoritative record the false-"up to date" fix reads back).
    {
        std::ofstream meta(staging / L"installed-release.json",
                           std::ios::binary | std::ios::trunc);
        const std::string body = "{\"version\":\"" +
            json_scan::json_escape(manifest.version) + "\"}";
        if (!meta || !meta.write(body.data(), (std::streamsize)body.size()).good()) {
            log::client("admin: could not write install metadata");
            cleanup_staging();
            broadcast_result("failed", "");
            return "failed";
        }
    }

    // 7. Atomic placement. The previous install survives any failed swap.
    // The LAST cancellation point sits before the first rename: once the
    // swap begins it either completes or rolls straight back (never a
    // cancel between the two renames).
    if (cancelled()) return "failed";
    ec.clear();
    std::filesystem::remove_all(previous, ec);
    if (was_installed) {
        if (!rename_with_retries(admin_dir, previous)) {
            // The live install could not be moved. "admin_running" is a
            // CLAIM and requires the Admin to actually be running; a lock
            // held by anything else (the 2026-09-04 loop: a process whose
            // CWD sat inside the Admin dir) is a plain failure, or the
            // page would tell the user to close a VIRULE that is not open.
            if (admin_running()) {
                log::client("admin: live install is locked; the Admin is running; not updated");
                cleanup_staging();
                broadcast_result("admin_running", "");
                return "admin_running";
            }
            log::client("admin: live install is locked with no Admin running; update failed");
            cleanup_staging();
            broadcast_result("failed", "");
            return "failed";
        }
        if (!rename_with_retries(staging, admin_dir)) {
            // Put the known-good install straight back.
            (void)rename_with_retries(previous, admin_dir);
            log::client("admin: staging swap failed; previous install restored");
            cleanup_staging();
            broadcast_result("failed", "");
            return "failed";
        }
        ec.clear();
        std::filesystem::remove_all(previous, ec);
    } else {
        if (!rename_with_retries(staging, admin_dir)) {
            log::client("admin: install placement failed");
            cleanup_staging();
            broadcast_result("failed", "");
            return "failed";
        }
    }
    ec.clear();
    std::filesystem::remove(zip_path, ec);

    // 8. Record the installed version (the manifest's), and retire any
    // launch-update failure hold: a fresh successful install/update is
    // proof the pipeline works again, and a hold for the version that
    // just landed (or an older one) is moot by definition.
    (void)state::update([&](state::State& s) {
        s.admin_version = manifest.version;
        if (shortcut) s.created_desktop_shortcut = true;
        return true;
    });
    clear_launch_update_hold();

    // 9. The desktop shortcut, when the browser's intent asked for one.
    if (shortcut) {
        if (create_desktop_shortcut()) {
            log::client("admin: desktop shortcut created");
        } else {
            // A missing shortcut is a cosmetic loss, never an install failure.
            log::client("admin: desktop shortcut could not be created");
        }
    }

    log::client("admin: " + std::string(was_installed ? "updated" : "installed") +
                " version " + manifest.version);
    const std::string result = was_installed ? "updated" : "installed";
    broadcast_result(result, manifest.version);
    return result;
}

// The whole install/update operation, with the lifecycle rules around the
// pipeline. Returns the wire state (or "busy" when another operation
// already runs).
//
// `native_feedback` = the client owns the visible feedback for this
// operation (a LOCAL caller: the Admin's Settings Update, the launch
// handoff). THE DEAD-AIR FIX (owner spec 2026-09-03): the moment the
// Admin has closed for an update, the client immediately shows the
// branded native "Updating…" card, keeps it up through download / verify /
// stage / replace, relaunches the updated Admin, and closes the card -
// the user never stares at nothing and never reopens VIRULE by hand.
//
// `card_at_start` = A WEBSITE-STARTED OPERATION (owner brief 2026-12-07:
// "When VIRULE is installing or updating, the branded native progress
// window must be visible throughout the operation. Website feedback must
// also accurately represent the operation."). The page's Install, Finish
// installing and Update put this native card up from the operation's
// first moment, in parallel with the page's own progress (the takeover's
// grammar: the page renders IN PARALLEL, never instead), with the existing
// lines: "Updating…" for an installed VIRULE, "Finishing up…" for a fresh
// install (owner answer 2026-12-07). Every exit settles the card: it
// retires only into a confirmed Desktop surface, an outcome with nothing
// to launch closes it, and a failure resolves it into "Something went
// wrong." while the page offers its Try again. This replaces the earlier,
// never owner-attributed "page-driven operations leave the visible flow to
// the page".
inline std::string run(bool shortcut, bool native_feedback = false,
                       bool card_at_start = false) {
    // EXPLICIT UNINSTALL WINS: once removal has begun, no install/update
    // may start (the bridge already refuses page/local requests; this is
    // the backstop for every internal caller).
    if (bridge::g_uninstalling.load()) {
        log::client("admin: install/update refused (uninstall in progress)");
        return "failed";
    }
    if (g_busy.exchange(true)) {
        // An operation is already in flight; its own result push covers
        // every connected page.
        return "busy";
    }
    struct BusyGuard {
        ~BusyGuard() {
            g_busy.store(false);
            // The operation ended (success or failure): push the fresh
            // lifecycle truth so every open tab drops its "Updating…"
            // immediately (admin_result already reaches the pages; this
            // covers tabs that only read status).
            bridge::push_lifecycle_status();
        }
    } busy_guard;
    // The operation began (updating:true): every open tab freezes its CTA
    // into "Updating…" now instead of on its next 15s poll.
    bridge::push_lifecycle_status();

    const bool was_installed = admin_installed();
    log::client(std::string("admin: ") + (was_installed ? "update" : "install") +
                " requested" + (shortcut ? " (desktop shortcut)" : ""));
    g_native_feedback_requested.store(native_feedback);
    g_from_page_requested.store(card_at_start);
    if (card_at_start && !result_card::is_working_visible()) {
        // A live Working card (a Setup takeover's "Finishing up…") is
        // ADOPTED, never destroyed and reshown (the v0.7.4 rule). Any OTHER
        // card still on screen (a 10 s "Something went wrong." from the try
        // before, the standalone card a page operation supersedes, which
        // closes asynchronously) would make show_working a silent no-op, so
        // it is closed and the Working card retried until it exists, the
        // takeover's bounded show_working_retry.
        const char* line = was_installed ? "Updating\xE2\x80\xA6" : "Finishing up\xE2\x80\xA6";
        for (int i = 0; i < 12 && !result_card::is_working_visible(); ++i) {
            if (result_card::is_visible()) {
                result_card::close();
                result_card::wait_closed(1000);
            }
            result_card::show_working(line, "");
            for (int j = 0; j < 10 && !result_card::is_working_visible(); ++j) Sleep(50);
        }
        if (!result_card::is_working_visible()) {
            log::client("admin: the native card for the website operation could not be shown");
        }
    }
    // An exit with no Desktop to retire into: nothing left to show closes
    // the card; a failure resolves it in place.
    auto settle_card = [card_at_start](bool failed) {
        if (!card_at_start || !result_card::is_working_visible()) return;
        if (failed) result_card::update("Something went wrong.", "");
        else result_card::close();
    };
    // THE CLIENT UPDATES ITSELF FIRST ("client_update"): its swap waits for
    // a safe point, and a visible card is never one (self_update_safe_point),
    // so the card is released here; the new client puts it up again from
    // the record (`from_page`). Holding it would hold the swap forever.
    auto release_for_client_update = [card_at_start]() {
        if (card_at_start && result_card::is_visible()) result_card::close();
    };
    if (g_on_user_operation) g_on_user_operation(); // the client checks itself too

    // THE CLIENT THE APPROVED ADMIN NEEDS, decided BEFORE any Admin is
    // closed (0.9.15): an Admin this client cannot serve is never installed
    // by it. The request is recorded, this client updates itself first, and
    // the new client runs the Admin update from the record (the header's
    // "THE ADMIN UPDATE RESUMES AFTER THE CLIENT'S OWN SWAP"). The Admin,
    // if open, stays open until the new client closes it for the update.
    {
        Manifest m;
        std::string why;
        if (fetch_manifest(m, why)) {
            note_client_requirement(m);
            remember_manifest(m);
            if (m.client_too_old) {
                const std::string first = client_update_first(m, shortcut, native_feedback,
                                                              g_launch_after_requested.load(),
                                                              [] { broadcast_result("failed", ""); });
                if (first == "failed") settle_card(true);
                else release_for_client_update();
                return first;
            }
        }
        // A fetch that failed is stated by the pipeline below, as before.
    }

    // THE CLIENT OWNS THE SHUTDOWN (owner spec 2026-09-03). A running
    // Admin is closed GRACEFULLY for the update: the initiating surface
    // (Admin Settings, virule.app) has already shown the approved
    // "Shutting down VIRULE" messaging, so a short grace lets it be seen,
    // then WM_CLOSE and a bounded wait. A refusal changes nothing and
    // still answers admin_running (the safe fallback, no longer the
    // normal path). An already-closed Admin skips all of this.
    bool closed_admin_for_update = false;
    if (was_installed && admin_running()) {
        log::client("admin: update requested while running; closing the Admin gracefully");
        Sleep(4000); // the approved shutdown-message grace
        if (!close_running_admin(25000)) {
            log::client("admin: the Admin did not close; nothing changed");
            // The Desktop is still open and the page shows its own
            // "Close VIRULE to update." with Try again: nothing to hold.
            settle_card(false);
            broadcast_result("admin_running", "");
            return "admin_running";
        }
        closed_admin_for_update = true;
        log::client("admin: the Admin closed; continuing the update");
    }

    // The Admin surface is gone; the client's own surface takes over NOW
    // (never a dead-air download). Idempotent when the launch handoff
    // already put the card up.
    if (native_feedback && closed_admin_for_update &&
        !result_card::is_working_visible()) {
        result_card::show_working("Updating\xE2\x80\xA6", "");
    }

    const std::string state = run_pipeline(shortcut, was_installed);

    if (state == "installed") {
        // A fresh install opens the Admin automatically; the Admin window
        // is the next feedback surface. The launch is WATCHED (audit M15):
        // a launch that concretely fails earns one bounded retry and then
        // the client-owned Try again card instead of silence. The card
        // retires only into a CONFIRMED Admin surface
        // (retire_card_into_admin_surface).
        launch_admin_with_recovery();
        if (native_feedback && result_card::is_working_visible()) {
            retire_card_into_admin_surface();
        }
    } else if (state == "updated") {
        if (closed_admin_for_update) {
            // Relaunch the Admin the client closed (the user never reopens
            // VIRULE by hand), watched + recovered, then retire the card:
            // next owner first, and genuinely PRESENTED first.
            launch_admin_with_recovery();
            if (native_feedback && result_card::is_working_visible()) {
                retire_card_into_admin_surface();
            }
        }
        // An update of an Admin that was already closed leaves the user
        // where they are (the caller may still choose to launch: the
        // launch handoff does).
        if (!closed_admin_for_update) settle_card(false);
    } else if (closed_admin_for_update) {
        // The update failed AFTER the Admin was closed for it. The
        // known-good install is untouched (atomic placement), so bring
        // VIRULE back rather than leaving the user with nothing; Settings
        // will still offer the update. If even the relaunch fails, the
        // recovery owns the failure surface; only a successful relaunch
        // resolves the card into the update-failed outcome.
        log::client("admin: update failed after shutdown; relaunching the previous Admin");
        launch_admin_with_recovery();
        if (native_feedback && result_card::is_working_visible()) {
            result_card::update("Something went wrong.", "");
        }
    } else if (state == "client_update") {
        // The pipeline's own backstop found the client too old: as above.
        release_for_client_update();
    } else if (state == "admin_running") {
        // The Desktop is open and stays open; the page says "Close VIRULE
        // to update." with Try again.
        settle_card(false);
    } else {
        // A failed install, or a failed update of a closed Desktop: nothing
        // was launched and nothing changed; the page offers Try again.
        settle_card(true);
    }
    return state;
}

// UPDATE ON VIRULE LAUNCH (owner spec 2026-09-03): a user-initiated VIRULE
// launch comes up CURRENT. The launching virule.exe (or admin_open) asks
// this client whether an approved update exists; when one does, the launch
// is handed here: the client shows the branded native "Updating…" card
// immediately (the launcher's splash may still be closing - a brief
// overlap beats a gap), waits for the handing-off Admin process to exit,
// performs the verified staged update, and launches ONLY the new Admin. A
// failed update never blocks the launch: the current known-good Admin
// opens instead (Settings still offers the update).
inline void launch_after_update_handoff() {
    if (!admin_installed()) return;
    if (bridge::g_uninstalling.load()) {
        log::client("admin: launch handoff refused (uninstall in progress)");
        return;
    }
    // ONE update transaction: a handoff that arrives while the operation
    // already runs JOINS it. The active operation owns the card and the
    // relaunch; a second thread waiting alongside it could only close the
    // live card early or launch a second Admin.
    if (g_busy.load()) {
        log::client("admin: launch handoff during an active update; joining it");
        return;
    }
    result_card::show_working("Updating\xE2\x80\xA6", "");
    // The virule.exe that handed off exits within moments; a bounded wait
    // covers it. Anything still running past it is a REAL Admin session
    // (which is never interrupted): focus it and stand down.
    // A windowless managed process (the headless delivery host) is no
    // Desktop session and is not waited on here (2026-12-07); whether the
    // update may proceed beside it is run()'s close step, unchanged.
    for (int i = 0; i < 40 && desktop_session_present(); ++i) Sleep(250);
    if (desktop_session_present()) {
        result_card::close();
        focus_running_admin();
        return;
    }
    // Re-verify against the approved manifest (fresh cache after the
    // handoff's own check, so this is instant; a genuinely stale cache
    // refetches, bounded by the HTTP timeouts).
    refresh_update_check(kUpdateCheckFreshMs);
    std::string approved;
    std::vector<std::string> withdrawn;
    approved_snapshot(approved, withdrawn);
    const std::string installed = authoritative_admin_version();
    const bool update = update_wanted(approved, installed, withdrawn);
    if (!update) {
        // Next surface first: the card holds until the Admin surface is
        // confirmed presented (a concrete launch failure resolves this
        // very card into Try again inside the recovery).
        launch_admin_with_recovery();
        retire_card_into_admin_surface();
        return;
    }
    if (launch_update_on_hold(approved, /*launch_context=*/true)) {
        // This exact update already failed at launch moments ago; the
        // relaunched Admin handing the launch straight back is the loop,
        // not a new user decision (the claim gate in update_status_json
        // normally prevents this handoff; this is the racing-message
        // backstop). Open the Admin and stand down. The handing-off
        // process has provably exited (the wait above), so the
        // launch-in-flight debounce from the fallback relaunch moments
        // ago must not swallow this one: the user's launch ends with a
        // visible Admin, always.
        log::client("admin: launch-time update for " + approved +
                    " recently failed; launching current Admin without retrying");
        g_last_admin_launch_tick.store(0);
        launch_admin_with_recovery();
        retire_card_into_admin_surface();
        return;
    }
    g_launch_after_requested.store(true);
    const std::string state = run(false, /*native_feedback=*/true);
    g_launch_after_requested.store(false);
    if (state == "updated") {
        // The Admin was not running, so run() left the launch to us (the
        // pipeline already cleared any failure hold on success). Watched +
        // recovered: the user's launch gesture ends with a visible Admin
        // or a visible Try again, never with nothing (audit M15), and the
        // card stays until that Admin surface is confirmed presented.
        launch_admin_with_recovery();
        retire_card_into_admin_surface();
    } else if (state == "client_update") {
        // This client updates itself first; the NEW client runs the Admin
        // update from the record and launches the Admin (launch_after),
        // with its own "Updating…" card. The swap waits for a safe point and
        // a visible card is never one, so this card is released now
        // (holding it held the swap, and the card, forever).
        result_card::close();
        log::client("admin: launch handoff waits for the client's own update; the new client finishes it");
    } else if (state == "busy") {
        // Another operation owns the lifecycle; its own feedback covers it.
        result_card::close();
    } else if (state != "installed") {
        // Never block a launch on a failed update, but remember the failed
        // transaction so the relaunched Admin's immediate re-handoff cannot
        // start it again (the persisted loop breaker above; it also holds
        // the launch path off this package across restarts).
        set_launch_update_hold(approved);
        log::client("admin: launch-time update did not complete; launching current Admin");
        launch_admin_with_recovery();
        retire_card_into_admin_surface();
    }
}

// admin_launch WITH NO APPROVED UPDATE (OWNER RULING 2026-10-22, for
// evaluation games built before this release, whose "Quit and Open VIRULE"
// sends admin_launch): the Admin opens or comes to the front as admin_open
// does, with NO card. One update transaction still wins (an operation in
// flight is joined). A virule.exe that handed its launch over may still be
// exiting as this runs: the running Admin is focused at once, and if it is
// gone within the next ten seconds (it was that exiting process) the Admin
// is launched, so the request always ends with a visible Admin.
inline void open_admin_without_update() {
    if (!admin_installed()) return;
    if (bridge::g_uninstalling.load()) {
        log::client("admin: launch request refused (uninstall in progress)");
        return;
    }
    if (g_busy.load()) {
        log::client("admin: launch request during an active update; joining it");
        return;
    }
    if (!desktop_session_present()) {
        (void)open_installed_admin();
        return;
    }
    focus_running_admin();
    log::client("admin: launch request without an update; focused the running Admin");
    for (int i = 0; i < 40; ++i) {
        Sleep(250);
        if (g_busy.load() || bridge::g_uninstalling.load()) return;
        if (!desktop_session_present()) {
            log::client("admin: the focused Admin was exiting; launching it");
            g_last_admin_launch_tick.store(0);
            (void)open_installed_admin();
            return;
        }
    }
}

// THE NEW CLIENT RUNS THE ADMIN UPDATE THE OLD ONE COULD NOT (0.9.15; see
// the header's "THE ADMIN UPDATE RESUMES AFTER THE CLIENT'S OWN SWAP").
// Called once at startup, after the self-update reconciliation and with
// the bridge up. A stale record, or one this very client version wrote
// (its swap never happened), is discarded: never a loop.
inline void resume_pending_update() {
    const PendingAdminUpdate p = load_pending_admin_update();
    if (!p.present) return;
    if ((long long)time(nullptr) - p.requested_utc >= kPendingAdminUpdateMaxAgeS) {
        log::client("admin: a stale pending Admin update record was discarded");
        clear_pending_admin_update();
        return;
    }
    if (p.recorded_by == VIRULE_CLIENT_VERSION_STRING) {
        if (p.requested_utc >= g_started_utc - 1) {
            // Written by THIS process moments ago (an Admin update asked for
            // right after startup): it waits for the swap, as recorded.
            return;
        }
        log::client("admin: the pending Admin update was recorded by this very client version; "
                    "the client's own update did not happen, so it is not resumed");
        clear_pending_admin_update();
        bridge::push_lifecycle_status();
        return;
    }
    if (bridge::g_uninstalling.load() || lifecycle::uninstall_intent_active()) {
        clear_pending_admin_update();
        return;
    }
    log::client("admin: resuming the Admin update recorded by client " + p.recorded_by);
    clear_pending_admin_update();
    if (p.launch_after) {
        // The update-on-launch handoff: the user's launch ends with a
        // visible Admin, exactly as launch_after_update_handoff promises.
        result_card::show_working("Updating\xE2\x80\xA6", "");
        g_launch_after_requested.store(true);
        const std::string state = run(p.shortcut, /*native_feedback=*/true);
        g_launch_after_requested.store(false);
        if (state == "updated" || state == "failed" || state == "admin_running") {
            launch_admin_with_recovery();
            retire_card_into_admin_surface();
        } else if (state == "busy" || state == "client_update") {
            result_card::close();
        }
        return;
    }
    g_from_page_requested.store(p.from_page);
    (void)run(p.shortcut, p.native_feedback, p.from_page);
}

} // namespace vclient::admin_install
