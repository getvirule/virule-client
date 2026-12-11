#pragma once
// A REFUSED OR UNSUCCESSFUL UNINSTALL LEAVES VIRULE OPERATIONAL (owner brief
// 2026-12-11, audit D4 / UD2-5: "Correct D4: a refused or unsuccessful
// uninstall must leave VIRULE operational.").
//
// The durable intent latch (shared/lifecycle_intent.hpp) is written FIRST,
// before any teardown, and every resurrection path stands down while it is
// set (docs/ARCHITECTURE.md, "The durable intent latch and the ordered
// teardown"). Before 2026-12-11 an attempt that aborted with NOTHING
// destroyed (the Desktop did not close, an update did not unwind, the
// removal helper could not be started, the helper found managed processes
// still running) kept the latch: the Client then refused to start and
// VIRULE Service stood down, with no way back but a retried uninstall or
// Setup.
//
// THE RULE, one function so it is tested on its own
// (tests\uninstall_abort): an abort ABANDONS the attempt, i.e. clears the
// latch and then restores residency, only when
//   - THIS attempt wrote the latch (a latch that was already set, by an
//     earlier partial removal, a helper still deleting files or another
//     entry point's attempt, is never cleared here),
//   - the latch still names THIS attempt as its owner (every attempt writes
//     its own id beside the latch, `UninstallAttempt`; an entry point that
//     joins while another attempt runs writes its id too, so the first
//     attempt's abort can no longer clear the latch under the second), and
//   - nothing has been destroyed (once the helper has started removing
//     files the latch stays: a partial removal is a genuinely proceeding
//     uninstall; Try again, Apps & Features and Setup stay the recovery).
// The latch is cleared and confirmed clear BEFORE residency is restored
// (VIRULE Service and a fresh Client refuse to run while it is set); a
// latch that does not clear restores nothing.
//
// The operations are injected: the real latch (HKCU) and the residency
// objects are never redirected by a test sandbox, so the tests use fakes and
// the Client wires the real ones (main.cpp). Nothing here reads the
// environment or the command line.

#include <functional>
#include <string>

#include "shared/lifecycle_intent.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace vclient::uninstall_abort {

// What one uninstall attempt has done so far.
struct Attempt {
    bool latch_preexisting = false;   // the latch was already set when this attempt began
    bool destruction_started = false; // the helper has begun removing files
};

struct Ops {
    std::function<bool()> latch_active;
    std::function<bool()> owned;      // the latch still names this attempt
    std::function<void()> clear_latch;
    std::function<void()> restore_residency;
    std::function<void(const std::string&)> log;
};

enum class Outcome {
    Abandoned,          // latch cleared, residency restored
    KeptPreexisting,    // the latch predates this attempt
    KeptDestroying,     // removal had begun
    KeptNotOwner,       // another attempt has claimed the latch since
    KeptClearFailed,    // the latch could not be cleared; nothing restored
};

inline Outcome abandon(const Attempt& a, const Ops& ops) {
    auto say = [&](const std::string& t) { if (ops.log) ops.log(t); };
    if (a.latch_preexisting) {
        say("uninstall: aborted; the intent latch predates this attempt and is kept");
        return Outcome::KeptPreexisting;
    }
    if (a.destruction_started) {
        say("uninstall: aborted after removal began; the intent latch is kept");
        return Outcome::KeptDestroying;
    }
    if (!ops.owned || !ops.owned()) {
        say("uninstall: aborted; the intent latch is no longer this attempt's (cleared, or claimed by another attempt); left as it is");
        return Outcome::KeptNotOwner;
    }
    if (ops.clear_latch) ops.clear_latch();
    if (ops.latch_active && ops.latch_active()) {
        say("uninstall: aborted; the intent latch could not be cleared");
        return Outcome::KeptClearFailed;
    }
    say("uninstall: aborted with nothing removed; intent cleared, VIRULE stays operational");
    if (ops.restore_residency) ops.restore_residency();
    return Outcome::Abandoned;
}

// THE HELPER'S GATE before it waits for processes and immediately before it
// removes anything. The helper NEVER writes the latch: it proceeds only
// while the latch is still set and, when its spawner owned the attempt
// (`latch_owner` non-empty), still names that attempt. A latch cleared in
// the meantime (a Virule-Setup install, newer explicit intent; or the
// owning attempt's own abort) or claimed by another attempt means: remove
// nothing.
inline bool helper_may_remove(bool latch_active, const std::wstring& current_owner,
                              const std::wstring& latch_owner) {
    if (!latch_active) return false;
    if (!latch_owner.empty() && current_owner != latch_owner) return false;
    return true;
}

// ---- the attempt id beside the latch (the real HKCU operations) ----
// The cross-repo value `UninstallInProgress` is unchanged; this adds one
// REG_SZ value in the same key, which lifecycle::clear_uninstall_intent
// removes with the key. Readers of the latch (the Desktop's copies of the
// check, Setup) never look at it.

inline constexpr const wchar_t* kAttemptValue = L"UninstallAttempt";

// A fresh id for one attempt: process id and tick count (unique on this
// computer for the life of an attempt; it is a name, not a secret).
inline std::wstring new_attempt_id() {
    return std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
}

// Name this attempt as the owner, THEN write the latch. False = either
// could not be written; the latch is then not written by this call
// (callers refuse to proceed, as before). An id written without a latch is
// inert (nobody reads it without the latch) and the next claim replaces it.
inline bool claim(const std::wstring& id) {
    if (id.empty()) return false;
    HKEY key = nullptr;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, lifecycle::kLifecycleKey, 0, nullptr, 0,
                        KEY_SET_VALUE, nullptr, &key, nullptr) != ERROR_SUCCESS) {
        return false;
    }
    const bool named = RegSetValueExW(key, kAttemptValue, 0, REG_SZ,
                                      reinterpret_cast<const BYTE*>(id.c_str()),
                                      (DWORD)((id.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS;
    RegCloseKey(key);
    if (!named) return false;
    return lifecycle::set_uninstall_intent();
}

// The attempt the latch names now (empty: none or unreadable).
inline std::wstring current_owner() {
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, lifecycle::kLifecycleKey, 0, KEY_QUERY_VALUE,
                      &key) != ERROR_SUCCESS) {
        return {};
    }
    wchar_t buf[64] = {};
    DWORD size = sizeof(buf) - sizeof(wchar_t);
    DWORD type = 0;
    const LSTATUS st = RegQueryValueExW(key, kAttemptValue, nullptr, &type,
                                        reinterpret_cast<BYTE*>(buf), &size);
    RegCloseKey(key);
    if (st != ERROR_SUCCESS || type != REG_SZ) return {};
    return std::wstring(buf);
}

// The real operations for attempt `id`; each entry point brings its own
// residency restore and log. An empty id owns nothing.
inline Ops real_ops(const std::wstring& id, std::function<void()> restore,
                    std::function<void(const std::string&)> log) {
    Ops ops;
    ops.latch_active = [] { return lifecycle::uninstall_intent_active(); };
    ops.owned = [id] { return !id.empty() && current_owner() == id; };
    ops.clear_latch = [] { lifecycle::clear_uninstall_intent(); };
    ops.restore_residency = std::move(restore);
    ops.log = std::move(log);
    return ops;
}

} // namespace vclient::uninstall_abort
