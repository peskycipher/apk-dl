# apk-dl

Download one Android APK straight from the Google Play Store, given the store
URL.

```console
$ apk-dl -o com.bitwarden.vault.apks 'https://play.google.com/store/apps/details?id=com.x8bit.bitwarden&pli=1'
apk-dl:  10% 2.4 MiB/s
...
apk-dl: 100% 2.6 MiB/s
apk-dl: wrote com.bitwarden.vault.apks (Bitwarden Password Manager 2026.12.0, APKS archive of base + 3 splits, 50.7 MiB)
```

Bitwarden ships as an Android App Bundle, so the file is a ZIP of `base.apk` and
its splits — installable with `adb install-multiple`, so `.apks` is the honest
name. If you name it `.apk`, apk-dl still writes it there and says what it is,
because a bundle cannot be one installable APK. An app that is not a bundle is
written as an ordinary `.apk`. Missing output directories are created.

Quote the URL: without quotes the shell interprets `&`.

## What it does

1. Parses the package ID out of the URL (`id=...`), rejecting any host other
   than `play.google.com`, any path other than `/store/apps/details`, and any
   `id` that is not a valid Android package name.
2. Validates the output path (`*.apk`, or `*.apks` for an app bundle; parent
   directory exists; target absent) before touching the network.
3. Signs in to Play with your account token, reads the app's current version,
   and requests that version's download from Google's delivery service.
4. Streams every file the install needs to hidden temp files beside the
   destination, printing progress on stderr, verifies each against the
   SHA-256/SHA-1 Google returned plus its ZIP header, then publishes it
   atomically. An app bundle's base and splits are packed into one `.apks`
   archive first. Any failure deletes the partial files; an existing
   destination is never overwritten.
5. With `-verify`, asks the Android SDK's own `apksigner` to verify every
   downloaded APK and compares its signer certificate with the publisher
   certificate Play reported. A mismatch, a bad signature, or a missing
   `apksigner` refuses the file — it never writes an unverified APK under that
   flag.
6. Exits `0` on success, `1` on a Play/network/filesystem failure, `2` on bad
   arguments, URL or output path.

## Requirements

| | |
|---|---|
| Go | 1.25 or newer |
| Third-party Go modules | `google.golang.org/protobuf`; `github.com/chromedp/chromedp` (only for the browser step of `-login`) |
| Browser (for `-login`) | any Chromium-family browser: Chromium, Chrome, Brave, Edge |
| `apksigner` (for `-verify`) | Android SDK build-tools; found on `PATH`, via `ANDROID_HOME`/`ANDROID_SDK_ROOT`, or `APKDL_APKSIGNER` |
| Protobuf compiler | `protoc` + `protoc-gen-go`, **only** to regenerate `internal/gplay/apkdl.pb.go`; the generated file is committed |
| Google account | one that can see the app, with a Play token (below) |
| Network | direct HTTPS to `android.clients.google.com`; proxies via `HTTP(S)_PROXY` |

## Build and test

```console
$ git clone <this repo> apk-dl && cd apk-dl
$ go build -o apk-dl .
$ go test ./...
$ ./apk-dl -h
```

Regenerating the protocol bindings after editing `internal/gplay/apkdl.proto`:

```console
$ go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.6
$ protoc -I . --go_out=. --go_opt=paths=source_relative internal/gplay/apkdl.proto
```

## Credentials

There is **no public, documented Google Play download API**. apk-dl speaks the
same private protocol the Play Store app uses (Finsky `fdfe`), so it authenticates
like a Play client: with a Google account email plus a Play token. Nothing works
anonymously.

The token is a bearer credential for your Google account. It is read only from
the environment or from `-login`'s stored file, never from a command-line flag,
so it stays out of your shell history and out of `ps`.

Two kinds are accepted:

| Kind | Look | How apk-dl uses it |
|---|---|---|
| **AAS token** (default) | `aas_et/...` | exchanged once per run for a short-lived Play AUTH token |
| **AUTH token** (`-auth`) | `ya29....` | used as-is; expires in about an hour |

### Getting the token: `apk-dl -login`

The only thing `-login` asks of you is signing in to your Google account. It
opens a browser at Google's sign-in page, waits for you to finish, reads the
one-shot OAuth token straight out of the browser's cookie store, exchanges it
for the long-lived AAS token, and stores that:

```console
$ apk-dl -login
apk-dl: opening a browser to sign in to Google
   … sign in in the window that opens …
apk-dl: stored a Play token for you@gmail.com in /home/you/.config/apk-dl/token
apk-dl: downloads now need no credentials in the environment
```

The window is a browser with its own throwaway profile, deleted afterwards; your
normal browser profile and its session are never used or modified. The account
name comes from Google's reply, so you do not have to type it either. `-login`
gives up after `-login-timeout` (default 5m) and needs a Chromium-family browser
(Chromium, Chrome, Brave, Edge) — pick one with `-browser /path/to/chrome` if it
cannot find yours.

Headless machines (a server with no display) can paste the token instead:

```console
$ export APKDL_EMAIL='you@gmail.com'
$ export APKDL_OAUTH_TOKEN='oauth2_4/…'    # from an accounts.google.com sign-in
$ apk-dl -login
```

The pasted token is single-use — Google spends it the moment `-login` exchanges
it, so a failed attempt needs a fresh one. Not a valid value in either path: any
Google account session cookie — `SID`, `HSID`, `SSID`, `APISID`, `SAPISID`,
`SIDCC`, `__Secure-{1,3}P{SID,APISID,SIDTS,SIDCC}`, `OSID` — whether pasted alone or as
a whole `Cookie:` header, and likewise an AUTH token (`ya29.…`) or a password.
Those are not credentials apk-dl can use, and a session cookie is an
account-takeover risk: rotate it if it was ever shared. `-login` rejects such
values before making a request, never echoes more than a recognised cookie name,
and names the mistake.

`-login` checks the destination first (an existing token needs `-force`), then
exchanges the OAuth token and **immediately** stores the AAS token and account
`0600` in a `0700` directory (atomically) — the OAuth token is single-use, so a
refusal or a later failure must never throw away what it bought. It then makes a
test request against Play and reports the result; if that test fails for a
transient reason the token is kept and the download can be retried. Location: `$APKDL_CONFIG`, else
`$XDG_CONFIG_HOME/apk-dl/token`, else `~/.config/apk-dl/token`; the email sits
beside it as `email`.

Afterwards every download authenticates from that stored file — no environment
variables at all:

```console
$ apk-dl -o com.bitwarden.vault.apk 'https://play.google.com/store/apps/details?id=com.x8bit.bitwarden&pli=1'
```

Precedence: `-e`/`-t` flags, then `APKDL_EMAIL`/`APKDL_TOKEN`/`APKDL_TOKEN_FILE`,
then the stored token and email. `-auth` marks the supplied token as a
short-lived AUTH token (`ya29.…`, as handed out by token dispensers) instead of
an AAS token.

The first request of every run registers a throwaway device identity with Google
(a "checkin"), then uploads that device's configuration — Play needs it to decide
which app version your device may receive. Nothing but the token and email is
written to disk, and only by `-login`.

## Supported Android versions and architectures

apk-dl pretends to be a Pixel 9a running Android 15 (API 35) with an
`arm64-v8a` primary ABI, `armeabi-v7a` and `x86_64` also declared. `-sdk N`
(21–40) changes the API level it claims, which changes what Play will serve —
use `-sdk 21` to check whether a device on Android 5 could install the app.

The client identity decides as much as the device does. apk-dl presents Vending
`45.8.21-31` (`vendingVersionCode` in `device.go`). That number must stay current:
Play answers an outdated client with a details document that has no
`versionCode`, then refuses purchase and delivery with `DF-DFERH-01` — which
looks like a bad token but is not.

What you get:

- **A single, self-contained APK** written to `.apk`, for an app that is not an
  Android App Bundle. All ABIs are inside the one file.
- **An app-bundle split set** written to `.apks`, for a publisher that ships an
  AAB: `base.apk` plus `split_config.*.apk`, each verified, packed into one ZIP
  container. apk-dl does not merge or re-sign them. Install the set with
  `adb install-multiple base.apk split_config.*.apk`, or with SAI on the device
  (bundletool itself expects its own `toc.pb`, which this archive does not carry).
  Naming the output `.apk` for such an app stops with a message saying exactly
  that, because a lone base APK installs and then crashes on a missing native
  library. Likewise `.apks` for a non-bundle app is refused: that would be a
  plain APK under a misleading name. Both refusals happen before any download.

Not downloaded and not supported: **paid or DRM'd apps** (refused before any
download), **expansion files (`.obb`)**, **asset packs**, and **specific older
version codes** (Play serves the current one for that device).

## Usage

```
usage: apk-dl -o FILE.apk PLAY_URL
       apk-dl -login

  -auth        treat the token as a short-lived AUTH token instead of an AAS token
  -browser string
               with -login, Chrome/Chromium binary to drive (default: found on PATH)
  -e string    Google account email (default $APKDL_EMAIL)
  -force       with -login, replace an already stored token
  -login       sign in to Google in a browser and store the resulting Play token
  -login-timeout duration
               with -login, how long to wait for the sign-in (default 5m0s)
  -o string    write the APK (or, for an app bundle, the .apks archive) to this file (required)
  -sdk int     device API level to present to Play (default 35)
  -t string    file containing the Play token (default $APKDL_TOKEN_FILE, else $APKDL_TOKEN)
  -v           log each Play request to stderr
  -verify      verify each APK's signature with apksigner before writing
```

Sample invocation, the Bitwarden example from the request:

```console
$ ./apk-dl -o com.bitwarden.vault.apks \
    'https://play.google.com/store/apps/details?id=com.x8bit.bitwarden&pli=1'
apk-dl:  10% 2.4 MiB/s
apk-dl:  20% 2.5 MiB/s
...
apk-dl: wrote com.bitwarden.vault.apks (Bitwarden Password Manager 2026.12.0, APKS archive of base + 3 splits, 50.7 MiB)
$ unzip -l com.bitwarden.vault.apks
  base.apk
  split_config.arm64_v8a.apk
  split_config.en.apk
  split_config.xxhdpi.apk
```

Diagnosing a failure:

```console
$ ./apk-dl -v -o x.apk 'https://play.google.com/store/apps/details?id=com.example'
apk-dl: checkin: registering device Pixel 9a
apk-dl: checkin: device id 3f912be881245a77
apk-dl: POST uploadDeviceConfig
apk-dl: auth: exchanging the AAS token for a Play session
apk-dl: GET toc
apk-dl: GET details
apk-dl: GET delivery
apk-dl:  10% 6.8 MiB/s
```

Common failures, all reported in one line on stderr:

| Message | Cause |
|---|---|
| `Play requires a signed-in account` | no stored token and no `APKDL_*` credentials |
| `the sign-in token is single-use` | `-login` was given a pasted token that was already spent |
| `cannot start a browser for sign-in` | no Chromium-family browser found; pass `-browser` or paste a token |
| `the browser window closed` | the sign-in window was closed before finishing |
| `that is not a Play OAuth token` | a session cookie, Cookie header, or AUTH token was passed to `-login` instead of the `oauth2_4/…` cookie |
| `... already exists; pass -force` | `-login` would replace the stored token (checked before the OAuth token is spent) |
| `token stored, but Play refused it` | verification after storing failed; the token is kept for a retry |
| `did not say which account it belongs to` | Google's reply omitted the email; the token is kept, pass `-e EMAIL` to finish |
| `Google rejected the Play credentials` | stale/invalid token, or wrong account |
| `has not accepted the Google Play terms of service` | account never opened Play; apk-dl will not accept them for you |
| `no such package on this account's storefront` | typo, removed app, or not published in the account's country |
| `is a paid app` | apk-dl downloads free apps only |
| `is not correctly signed` | `-verify` rejected the APK (bad signature or tampered content) |
| `signer does not match the publisher` | the APK's signer differs from the certificate Play reported for the app |
| `apksigner not found` | `-verify` needs the Android SDK build-tools; install them or set `APKDL_APKSIGNER` |
| `Play returned no version to request` | the client identity is stale; bump `vendingVersionCode` |
| `checksum mismatch` | the download did not match Google's hash; retry |
| `DF-DFERH-01` | Play's catch-all. Most often a request-shape or capability-blob mismatch rather than a bad token; retry once, then refresh `dfe.go` from a current Play client |

`DF-DFERH-01` is the failure mode to expect when Google rotates its client
protocol. It covers both request-shape drift (which endpoint, query vs form
body) and the client-identity blobs: `X-DFE-Encoded-Targets`/`X-DFE-Phenotype` in
`dfe.go` are copied from `EFForg/rs-google-play` and Aurora OSS, and the Play
request shapes follow the same clients — `purchase` takes its parameters in a
form body, and `delivery` is requested from `play-fe.googleapis.com`. Replace
those from a current client when Play starts refusing every request with good
credentials.

## Legal and terms-of-service constraints

Using this tool means using the Google Play service through an unofficial
client, and the constraints that apply are Google's, not this project's:

- **Google Play Terms of Service** (<https://play.google.com/about/play-terms/>,
  checked 2026-12-16) grant a licence to Content "for your personal,
  non-commercial use only", and prohibit selling, renting, redistributing,
  transmitting, modifying or sublicensing Content to any third party,
  "including with regard to any downloads of Content that you may obtain
  through Google Play". They also prohibit attempting to circumvent security
  features that restrict access to Play or its Content.
- The Play ToS also require a valid Google account and make you responsible for
  its security, and Google may disable an account that violates the Terms.

So: use apk-dl for **your own** apps, on **your own** devices, for
interoperability, backup, analysis or security research you are entitled to do —
not to republish, mirror or redistribute someone else's app, and not to build a
competing store or a bulk APK-scraping service. Downloading an APK does not
grant you a licence to that app beyond the one its publisher gives you; paid and
DRM'd apps are deliberately out of reach.

Practical risks to weigh before using a real account: automated Play clients are
detected and rate-limited, and there is a real, non-zero chance Google suspends
the account used. Use an account you are willing to lose. An app's absence from
Play in your country (`no such package`) is a regional restriction, not a bug to
work around.

## Layout

```
main.go                 CLI: flags, URL/package/output validation, run loop
auth.go                 OAuth → AAS token exchange, token storage and lookup
browser.go              drives a browser through the Google sign-in for -login
signature.go            -verify: apksigner-backed signature checks, publisher match
play.go                 Play client: checkin, auth, details, purchase, delivery
device.go               the impersonated handset and its device configuration
dfe.go                  Play capability blobs (from EFForg/rs-google-play, MIT)
output.go               atomic download, progress, hash + ZIP verification, .apks packing
internal/gplay/apkdl.proto   the protocol subset, protobuf source of truth
internal/gplay/apkdl.pb.go   generated bindings (committed)
```

`dfe.go`'s two capability blobs are copied from
[`EFForg/rs-google-play`](https://github.com/EFForg/rs-google-play)
(`gpapi/src/consts.rs`), MIT licensed — its copyright and permission notice is
in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) and applies to those
constants. The `.proto` field numbers follow the protocol definitions that
project and Aurora OSS publish; device configuration fields follow the
`device.properties` format they use. No other third-party code is included.
