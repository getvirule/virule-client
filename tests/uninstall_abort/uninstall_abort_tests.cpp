// A REFUSED OR UNSUCCESSFUL UNINSTALL LEAVES VIRULE OPERATIONAL (owner brief
// 2026-12-11, audit D4; client/uninstall_abort.hpp). Pure: the latch and
// residency are FAKES. The real latch (HKCU\Software\VIRULE\Lifecycle) and
// the residency events are not redirected by a test sandbox and would stand
// down the person's own installed VIRULE, so this test never touches them.
//
//   - nothing removed, this attempt's latch: cleared, confirmed clear, THEN
//     residency restored (the order matters: the service refuses to run
//     while latched);
//   - a latch that predates the attempt: kept, nothing restored;
//   - removal had begun: kept, nothing restored (the protective purpose);
//   - a latch that will not clear: nothing restored;
//   - a latch another attempt has claimed since (a joining entry point):
//     kept, nothing restored.
// The real registry half (claim, current_owner) is not exercised here, on
// purpose (it is HKCU itself).

#include <cstdio>
#include <string>
#include <vector>

#include "client/uninstall_abort.hpp"

namespace ua = vclient::uninstall_abort;

static int g_pass = 0, g_fail = 0;
static void check(const char* what, bool ok) {
    if (ok) { ++g_pass; std::printf("  ok   %s\n", what); }
    else    { ++g_fail; std::printf("  FAIL %s\n", what); }
}

struct Fake {
    bool latched = true;
    bool clear_works = true;
    bool owner = true;          // the latch still names this attempt
    std::vector<std::string> calls;
    ua::Ops ops() {
        ua::Ops o;
        o.latch_active = [this] { return latched; };
        o.owned = [this] { return owner; };
        o.clear_latch = [this] { calls.push_back("clear"); if (clear_works) latched = false; };
        o.restore_residency = [this] {
            // Residency must never be restored under a set latch.
            calls.push_back(latched ? "restore-while-latched" : "restore");
        };
        o.log = [](const std::string&) {};
        return o;
    }
};

int main() {
    {
        Fake f;
        const ua::Outcome r = ua::abandon(ua::Attempt{ false, false }, f.ops());
        check("nothing removed: abandoned", r == ua::Outcome::Abandoned);
        check("nothing removed: the latch is cleared", !f.latched);
        check("nothing removed: clear, THEN restore (never restored while latched)",
              f.calls == std::vector<std::string>{ "clear", "restore" });
    }
    {
        Fake f;
        const ua::Outcome r = ua::abandon(ua::Attempt{ true, false }, f.ops());
        check("pre-existing latch: kept", r == ua::Outcome::KeptPreexisting && f.latched);
        check("pre-existing latch: nothing cleared, nothing restored", f.calls.empty());
    }
    {
        Fake f;
        const ua::Outcome r = ua::abandon(ua::Attempt{ false, true }, f.ops());
        check("removal begun: kept", r == ua::Outcome::KeptDestroying && f.latched);
        check("removal begun: nothing cleared, nothing restored", f.calls.empty());
    }
    {
        Fake f;
        const ua::Outcome r = ua::abandon(ua::Attempt{ true, true }, f.ops());
        check("pre-existing and removal begun: kept", r != ua::Outcome::Abandoned && f.latched && f.calls.empty());
    }
    {
        Fake f;
        f.clear_works = false;
        const ua::Outcome r = ua::abandon(ua::Attempt{ false, false }, f.ops());
        check("a latch that will not clear: nothing restored",
              r == ua::Outcome::KeptClearFailed && f.calls == std::vector<std::string>{ "clear" });
    }
    {
        // A second entry point joined and claimed the latch: the first
        // attempt's abort must not clear it under the second.
        Fake f;
        f.owner = false;
        const ua::Outcome r = ua::abandon(ua::Attempt{ false, false }, f.ops());
        check("claimed by another attempt: kept, nothing cleared or restored",
              r == ua::Outcome::KeptNotOwner && f.latched && f.calls.empty());
    }
    {
        // Ops left unwired (no owner check): never cleared.
        const ua::Outcome r = ua::abandon(ua::Attempt{ false, false }, ua::Ops{});
        check("unwired ops: an unknown owner is never cleared", r == ua::Outcome::KeptNotOwner);
    }
    {
        // Ops left unwired: no crash, the rule still holds.
        const ua::Outcome r = ua::abandon(ua::Attempt{ true, false }, ua::Ops{});
        check("unwired ops: a pre-existing latch is still kept", r == ua::Outcome::KeptPreexisting);
    }
    {
        // THE HELPER'S GATE: it never re-writes the latch; it removes only
        // while the latch is set and (when it has an owner) still its own.
        check("helper: latch set, its own attempt: may remove",
              ua::helper_may_remove(true, L"7-1", L"7-1"));
        check("helper: latch cleared meanwhile (Setup, or the owner's abort): removes nothing",
              !ua::helper_may_remove(false, L"", L"7-1"));
        check("helper: latch cleared, no owner given: removes nothing",
              !ua::helper_may_remove(false, L"", L""));
        check("helper: latch claimed by another attempt: removes nothing",
              !ua::helper_may_remove(true, L"9-2", L"7-1"));
        check("helper: latch set, owner unreadable: removes nothing",
              !ua::helper_may_remove(true, L"", L"7-1"));
        check("helper: no owner given (latch predated the attempt), latch set: may remove",
              ua::helper_may_remove(true, L"9-2", L""));
    }
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
