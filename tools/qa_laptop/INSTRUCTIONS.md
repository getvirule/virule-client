# VIRULE staging QA laptop: what to run, step by step

This folder holds everything for the tests that must run on your Windows 11
STAGING QA laptop. It never touches production, and it never touches your own
Windows user or the staging VIRULE installed there. Everything runs in
separate, throwaway Windows test users, because two things cannot be
sandboxed on one Windows user: the per-session Windows objects VIRULE uses
to keep the Client and VIRULE Service resident, and the per-user registry
(HKCU).

When you are done, send back the results folders named at the end of each
part (zip them). Nothing in them is secret: machine PUBLIC keys, ids, log
lines and pass/fail counts.

Versions on staging these steps expect: VIRULE Client 0.9.37 and VIRULE
Desktop alpha.94 (or newer), the staging service and website as of
2026-12-04. Parts 1 and 3 install whatever staging currently publishes.
Part 3 needs Client 0.9.37 or newer, the first Client with the new
uninstall authorization; its checks say so if an older one is installed.

## 0. Once: prepare the laptop (your own Windows user)

1. Install Node.js (the current LTS, version 24 or newer). Open Windows
   PowerShell and run:

       winget install OpenJS.NodeJS.LTS

   Accept the prompts. Then close PowerShell. (Node is installed for every
   Windows user on the laptop.)
2. Copy this whole `qa-laptop` folder to
   `C:\Users\Public\Documents\VIRULE-QA\qa-laptop` so every Windows user can
   read it. If it arrived as a zip downloaded from the internet: right-click
   the zip, Properties, tick Unblock, OK, then extract.
3. Create three local Windows users. In Settings > Accounts > Other users
   (on some Windows 11 versions: Settings > Accounts > Family & other users),
   choose Add account > "I don't have this person's sign-in information" >
   "Add a user without a Microsoft account", and use exactly these names:
   - `VIRULEQA` (parts 1 and 3),
   - `VIRULEQA-Dev` and `VIRULEQA-Tester` (part 2).
   Standard (not administrator) accounts are right. Every tool checks the
   name of the Windows user it runs as and refuses any other user.
4. SIGN OUT, do not just switch users. VIRULE's local connection (port
   47612) is shared by the whole laptop, not per user: a VIRULE that stays
   running in another signed-in user would be stopped by these tests, or
   would block them. So before each step below, sign the previous user out
   (Start > account picture > Sign out), including your own user before
   each part. Signing out leaves your own staging VIRULE installed and
   unchanged; it simply starts again at your next sign-in.

## Part 1: the native tests (Windows user VIRULEQA)

These are `residency_test`, `client_requirement_test`, `self_update_test`
scenario F, and the new Desktop Client-repair test. The first three run a
NON-SHIPPING test build of the Client (it carries throwaway test keys and is
never published) in a throwaway folder under `%TEMP%`.

1. Sign every other user out (your own included), then sign in as
   `VIRULEQA`. Do not install VIRULE in this user yourself.
2. Open Windows PowerShell and run:

       cd C:\Users\Public\Documents\VIRULE-QA\qa-laptop
       powershell -ExecutionPolicy Bypass -File .\Run-QaLaptopTests.ps1 -Test check

   It must end with "This user is ISOLATED" and no PROBLEM line.
3. The three shared tests (about 15 to 30 minutes; small windows may flash):

       powershell -ExecutionPolicy Bypass -File .\Run-QaLaptopTests.ps1 -Test shared -IAmTheQaTestUser

4. Install the LIVE staging VIRULE for this user (the staging Setup, then the
   Desktop through the Client; several minutes). When the VIRULE Setup window
   appears, let it finish:

       powershell -ExecutionPolicy Bypass -File .\Run-QaLaptopTests.ps1 -Test install_staging -IAmTheQaTestUser

5. The Desktop Client-repair test (5 to 10 minutes). The VIRULE Desktop
   window opens by itself: leave it alone, the runner closes it at the end.

       powershell -ExecutionPolicy Bypass -File .\Run-QaLaptopTests.ps1 -Test client_repair -IAmTheQaTestUser

   What it proves: with the Client missing, the Desktop fetches the live
   signed Client manifest, verifies it (and records its serial), reinstalls
   the Client and writes the Apps & Features entry. The original Client and
   entry are put back afterwards.
6. Go on with part 3 in this same user (it uses the staging VIRULE that step
   4 installed). Send the results at the end of part 3.

## Part 2: the one-time QA key rollover (users VIRULEQA-Dev and VIRULEQA-Tester)

START PART 2 ONLY WHEN WE TELL YOU THE STAGING SERVICE IS READY FOR IT. The
staging service's rollover storage must be in place first; we deploy it
before we hand part 2 over, and nothing on our side changes it while you
run part 2.

Goal: prove that a QA relationship that existed BEFORE the update converts
by itself when the updated Desktop and Client start, for the developer's
issuer pin and for the tester's binding.

What is real and what is simulated, plainly: staging has no relationship
made by the old software, and the old software is no longer available. So
the old-style relationship is made by the `qa-seed` tool, which sends
exactly the messages the old software sent (the same legacy-only requests,
signed with each user's real VIRULE machine key, unlocked with Windows' own
protection as that user and never shown or copied). It is not the old
software itself. On the developer side the key is a FRESH one that the
updated Client creates in step D2 (the reason is in D2). The conversion you
then watch is done by the real installed staging Desktop and Client.

ORDER MATTERS. The updated Desktop converts the developer's relationships
the first time it starts after they exist, and only those; the updated
Client converts the tester's binding once it holds the old credential. So
the seed always comes BEFORE the step that starts the updated software.
Follow the steps in this order.

All commands run in Windows PowerShell from
`C:\Users\Public\Documents\VIRULE-QA\qa-laptop`. The two users exchange a
small file through `C:\Users\Public\Documents\VIRULE-QA-SEED`.

### D1. Developer: install and prepare (user VIRULEQA-Dev)

1. Sign every other user out, then sign in as `VIRULEQA-Dev`. Install
   staging VIRULE the way you normally do (the staging site, Get VIRULE,
   then Install Dev Tools), signed in with a staging developer account.
2. In the VIRULE Desktop: an Organization, a game with QA turned on (its
   TESTING FOR organization set), and a QA tester named `Seed Tester` on
   that game's QA list. Do NOT click Copy Invite for this tester.
3. Close the Desktop. Do not start it again until step D3.

### D2. Developer: seed the old-style invitation (user VIRULEQA-Dev)

    .\qa-seed.cmd developer-pick --list
    .\qa-seed.cmd developer-pick --game "<your game's title>" --tester "Seed Tester"
    .\qa-seed.cmd developer-reset-identity
    .\qa-seed.cmd developer-invite

`developer-reset-identity` is needed because step D1 already started the
updated Desktop, which converted this machine's key for good, so a
relationship made with that key now would never convert. The command
stops this user's VIRULE Client, sets the machine identity aside (renamed
in place, not deleted), starts a fresh Client and waits until it has made
a NEW identity (up to three minutes). It answers with the old and the new
public key. If it says the fresh Client did not create a new identity in
time: sign out, sign back in as `VIRULEQA-Dev` (that starts the Client
fresh), wait one minute, run `.\qa-seed.cmd status` (it must show a new
`machine_public_key`), then run `developer-invite`.

`developer-invite` must answer `invited`. Do not start the Desktop yet.

### T1. Tester: install the Client and redeem the old way (user VIRULEQA-Tester)

1. Sign `VIRULEQA-Dev` out, then sign in as `VIRULEQA-Tester`. Run the
   staging Setup from this folder:
   `dev\VIRULE\virule-client\build\Release\x64\staging\Virule-Setup.exe`
   and let it finish. Wait one minute.
2. Run:

       .\qa-seed.cmd status
       .\qa-seed.cmd tester-redeem

   `status` must show a `machine_public_key` and `qa_tester_cred` absent.
   `tester-redeem` must answer `redeemed`.

### D3. Developer: start the updated Desktop (user VIRULEQA-Dev)

1. Sign `VIRULEQA-Tester` out, then sign in as `VIRULEQA-Dev`. Start the
   VIRULE Desktop and wait one minute (it converts this machine's QA issuer
   pins when it starts).
2. Run `.\qa-seed.cmd status`: `issuer_rollover_enrolled` must be `true`.
   If it is `false`: close the Desktop, start it again (it retries only
   when it starts), wait one minute and run `status` again. If it is still
   `false`, stop here and send `.\qa-seed.cmd collect --role developer`.
3. In the Desktop, on `Seed Tester`, click Copy Invite once. DO NOT open,
   send or paste the link anywhere: it only makes the Desktop follow this
   tester (if the tester's VIRULE redeemed it, the result of this test would
   be lost). Wait until the tester shows Connected.
4. Make a QA build of the game the way you normally do and copy the built
   game folder to `C:\Users\Public\Documents\VIRULE-QA-BUILD`.
5. Run:

       .\qa-seed.cmd collect --role developer

### T2. Tester: the updated Client and the QA build (user VIRULEQA-Tester)

1. Sign `VIRULEQA-Dev` out, then sign in as `VIRULEQA-Tester`. Signing in
   starts the VIRULE Client fresh, and it converts its QA credential when it
   starts. Wait one minute.
2. Run `.\qa-seed.cmd status`: `tester_rollover_enrolled` must be `true` and
   `qa_tester_h1_cred` must list the relationship (with an `fpr`).
   If either is not so yet, go on with step 3 anyway: launching the QA game
   makes the game ask the VIRULE Client to convert right then (on its own
   the Client tries only when it starts and then every six hours).
3. Launch the QA build's game from `C:\Users\Public\Documents\VIRULE-QA-BUILD`.
   The QA panel must appear (the first launch may wait a few seconds for the
   Client). Close the game.
   If step 2 was not `true`: run `.\qa-seed.cmd status` again now. If it is
   `true` now but the panel did not appear, launch the game once more (it
   reads the new credential at launch). If it is still not `true`: sign out,
   sign back in as `VIRULEQA-Tester` (that starts the Client fresh), wait
   one minute, run `status` and launch the game once more. If it is still
   not `true`, stop here and go to step 4.
4. Run:

       .\qa-seed.cmd collect --role tester

### Send back

Zip `C:\Users\Public\Documents\VIRULE-QA-SEED\results` and tell me whether
the QA panel appeared in T2 step 3. We then read the staging service records
for the two machine public keys in those results (a read-only check on our
side).

## Part 3: uninstall from the website (Windows user VIRULEQA, after part 1)

This checks the website's Uninstall VIRULE with the updated Client, which
accepts only the new (post-quantum) uninstall authorization the staging
website now passes on. Both choices of the website's dialog: keep local
data, then delete local data.

1. Sign every other user out, then sign in as `VIRULEQA` (part 1 left the
   staging VIRULE installed there). Open PowerShell in this folder.
2. Uninstall keeping data:

       powershell -ExecutionPolicy Bypass -File .\Run-QaLaptopTests.ps1 -Test uninstall_keep -IAmTheQaTestUser

   When it says NOW, in Microsoft Edge (this is the first time this Windows
   user's Edge meets the site, so it must be allowed once):
   1. Open `https://virule-api-staging.heath-michaels9441.workers.dev/`.
      The button at the top right reads "Get VIRULE Dev Tools" and there
      is no "Uninstall VIRULE" at the bottom yet: the website reaches the
      VIRULE on this PC only after Edge allows it, and only a click on the
      page can make Edge ask.
   2. Click "Get VIRULE Dev Tools". The page says "Your browser will ask
      you for permission." and Edge asks whether the site may access other
      apps and services on this device: click Allow.
   3. What follows is what that button does on a PC where VIRULE is already
      installed: the page connects, the VIRULE Client records Dev Tools for
      this installation, and the VIRULE Desktop opens. That is expected and
      harmless here: those records live in VIRULE's client folder, which
      this very uninstall removes, and `VIRULEQA` is never signed in to an
      account, so nothing reaches any account. If the Desktop opened, CLOSE
      its window.
   4. At the bottom of the page click "Uninstall VIRULE". In
      "Uninstall VIRULE?" leave "Delete local data" UNTICKED and click
      Uninstall.
   The runner watches the uninstall and checks the result.
   If Edge asks nothing and the page says "Your browser is blocking access
   to VIRULE.", Edge blocked this site earlier for this user: close the
   runner window and send the results. If "Uninstall VIRULE" does not
   appear within a minute after Allow, refresh the page once (the
   permission is kept); if it still does not appear, close the runner window
   and send the results.
3. Install the Client again (the staging Setup window appears; let it
   finish):

       powershell -ExecutionPolicy Bypass -File .\Run-QaLaptopTests.ps1 -Test reinstall_client -IAmTheQaTestUser

4. Uninstall deleting data:

       powershell -ExecutionPolicy Bypass -File .\Run-QaLaptopTests.ps1 -Test uninstall_delete -IAmTheQaTestUser

   When it says NOW: open the same address in Edge. Edge still allows the
   site from step 2, so the page connects by itself and "Uninstall VIRULE"
   is at the bottom with no click. With only the Client installed, the
   button at the top right reads "Finish installing" (with an "Add a desktop
   shortcut" box) or "Get VIRULE Dev Tools": do NOT click it, and leave the
   box alone; either button would install the Desktop again. Click
   "Uninstall VIRULE", TICK "Delete local data" and click
   Uninstall & Delete Data. If "Uninstall VIRULE" is not there: refresh the
   page once; if it is still not there, close Edge and open the address
   again; if it is still not there, close the runner window and send the
   results.
5. Send back: every folder under `qa-laptop\results\` whose name starts with
   `<laptop name>-VIRULEQA-` (parts 1 and 3; zip them together).

## Part 4 (OPTIONAL): Super Admin on your own staging user

None of part 4 is required for anything to keep working. Your existing
Super Admin license and your registered Dashboard device keep working
exactly as before; the steps below only add the new (post-quantum) forms
beside them. Skip part 4 if you do not use Super Admin on staging.

Part 4 runs in YOUR OWN Windows user on the QA laptop (where your staging
VIRULE Desktop and Super Admin are), with that Desktop at alpha.94 or
newer. Steps b and c also need the development laptop, because only it
holds the staging Cloudflare credential (step b) and the license signing
key (step c, custody). Nothing secret travels from the development laptop
except the license file of step c.

### a. With no change: the Dashboard still signs in

1. Sign every test user out, then sign in as yourself.
2. Open the VIRULE Desktop and its Dashboard. It must open and show its
   data, signed in with your existing license and device, as before.
   SEND BACK (a.2): "a.2: signed in" or "a.2: not signed in", the time (to the
   minute) and, if not, exactly what the Dashboard showed.

### b. Optional: register this device's new key

1. On the QA laptop, as yourself: open the Dashboard once with the Desktop
   (alpha.94 or newer; that creates the device's new ML-DSA key beside
   its existing one), then close the Desktop.
2. In PowerShell, from `C:\Users\Public\Documents\VIRULE-QA\qa-laptop`:

       powershell -ExecutionPolicy Bypass -File .\Run-QaLaptopTests.ps1 -Test superadmin_export

   It copies ONLY the public values of this user's staging Dashboard device
   (from `%LOCALAPPDATA%\VIRULE\security\super_admin_device.staging.cred`
   and `super_admin_device.staging.pq.cred`) into a `superadmin-device-public`
   folder under `qa-laptop\results\`, and prints the device key. It changes
   nothing.
3. Copy that `superadmin-device-public` folder to the development laptop
   (any folder, for example `C:\Temp\superadmin-device-public`).
4. On the development laptop, in PowerShell:

       cd D:\Dropbox\Dropbox\development\VIRULE
       node v2_mvp\helpers\superadmin_device_register.mjs --env staging --label "QA laptop" --security-dir C:\Temp\superadmin-device-public

   It prints the device key, the new key's fingerprint and three commands.
   Then, from `D:\Dropbox\Dropbox\development\VIRULE_BACKEND`, with the
   staging Cloudflare credential, run ONE of the first two commands it
   printed: "a registered v1 device" if this laptop's Dashboard was already
   registered (the usual case), "a new device" otherwise. Then run its
   check command: `mldsa65_key_chars` must be 2603.
   SEND BACK (b.4): which of the two commands you ran, and the one row the
   check command printed (device_key, label, created_utc, revoked_utc,
   last_session_utc, mldsa65_key_chars: public values only).
5. Back on the QA laptop: open the Dashboard again. It must sign in.
   From now on this device can sign in ONLY with the new proof (the service
   refuses the old one for a device registered with the new key), so a
   Dashboard that signs in is using the new proof. No log line on the
   laptop names the proof; to see it on our side, run the check command of
   step 4 again: `last_session_utc` shows the time of this sign-in.
   (A Dashboard already open before step 4 keeps working for up to 15
   minutes on its old session; the new proof applies from its next
   sign-in. An older Desktop on this device is refused from step 4 on.)
   SEND BACK (b.5): "b.5: signed in" or "b.5: not signed in", the time (to
   the minute) you opened the Dashboard, what it showed if it did not sign
   in, and the check command's row run again after it (its
   `last_session_utc` must be at or after that time).

### c. Optional: a new-form license beside the existing one

1. On the development laptop (the signing key never leaves it):

       cd D:\Dropbox\Dropbox\development\VIRULE
       node v2_mvp\helpers\superadmin_license_sign.mjs check-key --env staging
       node v2_mvp\helpers\superadmin_license_sign.mjs sign --env staging --expires never --out C:\Temp\superadmin.staging.h1.lic
       node v2_mvp\helpers\superadmin_license_sign.mjs verify --env staging --in C:\Temp\superadmin.staging.h1.lic

   (or `--expires <YYYY-MM-DD>` for a dated license).
2. Carry `superadmin.staging.h1.lic` to the QA laptop privately (a USB
   stick or your own storage, not email): like your existing license, it
   turns on Super Admin wherever it is placed.
3. On the QA laptop, put it BESIDE your existing license, which stays: in
   the folder of the file that the environment variable
   `VIRULE_SUPERADMIN_LICENSE` names (or, when that variable is not set,
   `D:\Dropbox\Dropbox\development\VIRULE_SECURITY\tools\license\`), with
   the existing file's name and `.staging.h1.lic` in place of `.lic` (for
   `superadmin.lic`: `superadmin.staging.h1.lic`).
4. Start the Desktop: Super Admin must be there as before (it unlocks with
   either license). Optional check that the new license alone unlocks it:
   close the Desktop, rename the existing license by adding `.off` to its
   name, start the Desktop (Super Admin must still be there), close it, and
   rename the existing license back.
   SEND BACK (c.4): whether Super Admin was there with both licenses, and,
   if you did the optional check, whether it was there with the new license
   alone (and that the existing license is back under its own name).

## If something goes wrong

- A PROBLEM line from `-Test check`: fix it (usually Node) and run it again.
- `REFUSED` from any command: it says why; nothing was changed by that
  command. Do not work around it; send the message back.
- A run that stopped part way (the window was closed, the laptop restarted,
  a test hung): do NOT run the same test again on top of it. These users
  are throwaway, so the recovery is to start the user over:
  1. Sign the user out.
  2. As your own user: Settings > Accounts > Other users (or Family & other
     users), select the user, Remove, then "Delete account and data".
  3. Create the user again with the same name (step 0.3).
  4. Part 1 or 3 (`VIRULEQA`): start part 1 again from its step 1, then
     part 3.
     Part 2: remove and recreate BOTH `VIRULEQA-Dev` and `VIRULEQA-Tester`,
     delete the folders `C:\Users\Public\Documents\VIRULE-QA-SEED` and
     `C:\Users\Public\Documents\VIRULE-QA-BUILD`, tell us, and start part 2
     again from D1 once we say so. (New users have new machine keys; what an
     interrupted run left on the staging service is unused test data.)
  The client-repair test refuses to start when an earlier run of it was
  interrupted, and names this recovery.
