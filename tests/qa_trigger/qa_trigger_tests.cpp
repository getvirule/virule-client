// THE HYBRID QA CREDENTIAL AT FIRST NEED, the Client's half
// (client/qa_flow.hpp hybrid_refresh_now; the orchestrator's M3,
// 2026-12-03): a QA build's wrapper that finds no hybrid tester credential
// asks over the local bridge; the Client runs its hybrid QA pass NOW,
// answers within the bound, and runs at most one prompted pass a minute.
// Sandboxed LOCALAPPDATA with no QA credential: the pass makes no network
// call (there is nothing to roll over or ask for). Starts no client.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <cstdio>
#include <filesystem>
#include <string>

#include "client/qa_flow.hpp"

namespace fs = std::filesystem;

static int g_pass = 0, g_fail = 0;
static void check(const std::string& name, bool ok) {
    if (ok) { ++g_pass; std::printf("ok   %s\n", name.c_str()); }
    else { ++g_fail; std::printf("FAIL %s\n", name.c_str()); }
}

int main() {
    const fs::path root = fs::temp_directory_path() / ("virule-qa-trigger-test-" + std::to_string((long long)time(nullptr)));
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);
    SetEnvironmentVariableW(L"LOCALAPPDATA", root.wstring().c_str());
    check("the run is sandboxed (LOCALAPPDATA redirected)", vclient::paths::environment_redirected());

    const ULONGLONG t0 = GetTickCount64();
    const std::string first = vclient::qa_flow::hybrid_refresh_now(6000);
    const ULONGLONG took = GetTickCount64() - t0;
    check("the first ask runs the pass and answers done", first == "{\"type\":\"qa_hybrid_refresh\",\"done\":true}");
    check("...well inside the bound (no credential here: no network call)", took < 3000);
    const std::string second = vclient::qa_flow::hybrid_refresh_now(6000);
    check("a second ask within a minute repeats nothing", second == "{\"type\":\"qa_hybrid_refresh\",\"done\":false,\"recent\":true}");
    vclient::qa_flow::hybrid_refresh_tick().store(GetTickCount64() - 61000);
    check("after a minute the pass runs again", vclient::qa_flow::hybrid_refresh_now(6000) == first);
    check("nothing was written to the hybrid store (no credential to ask for)",
        !fs::exists(vclient::paths::security_dir() / vclient::qa_credential::kH1FileName));
    check("and no rollover was made in a sandbox (no record)", !fs::exists(vclient::qa_flow::hybrid_record_file()));

    SetEnvironmentVariableW(L"LOCALAPPDATA", nullptr);
    fs::remove_all(root, ec);
    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
