// THE SANDBOXED USERPROFILE (owner condition 2026-12-04): a harness client
// runs with LOCALAPPDATA, TEMP AND USERPROFILE redirected into its throwaway
// tree, so it never reads or writes the real profile. The profile is
// <root>\profile with its AppData\Local CREATED: the shell builds the known
// Local AppData folder from %USERPROFILE%\AppData\Local, and a binary that
// asks it without KF_FLAG_DONT_VERIFY (a permanent signed Setup, an older
// Client) fails on a folder that does not exist and would read the run as
// real (shared/paths.hpp environment_redirected). With the folder present
// every build answers <root>\profile\AppData\Local, which is not LOCALAPPDATA
// (<root>), so every build reads the run as sandboxed.
import fs from "node:fs";
import path from "node:path";

export function sandboxProfile(root) {
  const profile = path.join(root, "profile");
  fs.mkdirSync(path.join(profile, "AppData", "Local"), { recursive: true });
  return profile;
}
