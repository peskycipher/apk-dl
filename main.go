// Command apk-dl downloads an Android APK from the Google Play Store.
//
//	apk-dl -o com.bitwarden.vault.apk 'https://play.google.com/store/apps/details?id=com.x8bit.bitwarden&pli=1'
//
// Play serves apps only to an authenticated Play client. Run `apk-dl -login`
// once with a one-shot Play OAuth token to store the account's long-lived AAS
// token; downloads then need no credentials in the environment. Tokens are
// also read from APKDL_EMAIL and APKDL_TOKEN (or APKDL_TOKEN_FILE). See
// README.md for how to obtain an OAuth token, and for the terms-of-service
// constraints that apply to using one.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// errHelp marks a request for the usage text: it is not a failure.
var errHelp = errors.New("help requested")

// Exit codes keep scripting failures distinguishable.
const (
	exitOK    = 0
	exitError = 1 // Play, network or filesystem failure
	exitUsage = 2 // bad arguments, URL or output path
)

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, os.Stderr))
}

type options struct {
	output       string
	appURL       string
	email        string
	tokenFile    string
	authToken    bool
	verbose      bool
	sdk          int
	login        bool
	verify       bool
	force        bool
	browser      string
	loginTimeout time.Duration
}

func parseFlags(args []string, stderr io.Writer) (*options, error) {
	o := &options{}
	fs := flag.NewFlagSet("apk-dl", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.output, "o", "", "write the APK to this file (required)")
	fs.StringVar(&o.email, "e", "", "Google account email (default $APKDL_EMAIL)")
	fs.StringVar(&o.tokenFile, "t", "", "file containing the Play token (default $APKDL_TOKEN_FILE, else $APKDL_TOKEN)")
	fs.BoolVar(&o.authToken, "auth", false, "treat the token as a short-lived AUTH token instead of an AAS token")
	fs.BoolVar(&o.login, "login", false, "sign in to Google in a browser and store a Play token, then exit")
	fs.BoolVar(&o.verify, "verify", false, "verify the APK signature with apksigner before writing the output")
	fs.BoolVar(&o.force, "force", false, "with -login, replace an already stored token")
	fs.StringVar(&o.browser, "browser", "", "with -login, path to the Chrome/Chromium binary to drive (default: found on PATH)")
	fs.DurationVar(&o.loginTimeout, "login-timeout", 5*time.Minute, "with -login, how long to wait for the Google sign-in")
	fs.BoolVar(&o.verbose, "v", false, "log each Play request to stderr")
	fs.IntVar(&o.sdk, "sdk", 35, "device API level to present to Play")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: apk-dl -o FILE.apk PLAY_URL")
		fmt.Fprintln(stderr)
		fmt.Fprintln(stderr, "downloads an Android APK straight from the Google Play Store")
		fmt.Fprintln(stderr)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, errHelp
		}
		return nil, err
	}
	if o.login {
		if fs.NArg() != 0 {
			return nil, fmt.Errorf("-login takes no arguments, got %d", fs.NArg())
		}
		if o.output != "" {
			return nil, errors.New("-login does not download anything; drop -o")
		}
		if o.sdk < 21 || o.sdk > 40 {
			return nil, fmt.Errorf("-sdk %d is outside the supported range 21-40", o.sdk)
		}
		return o, nil
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return nil, fmt.Errorf("expected exactly one Google Play app URL, got %d arguments", fs.NArg())
	}
	o.appURL = fs.Arg(0)
	if o.output == "" {
		return nil, errors.New("missing -o: the output APK filename is required")
	}
	if o.sdk < 21 || o.sdk > 40 {
		return nil, fmt.Errorf("-sdk %d is outside the supported range 21-40", o.sdk)
	}
	return o, nil
}

// run is main without the exit, so tests can drive it.
func run(args []string, getenv func(string) string, stderr io.Writer) int {
	o, err := parseFlags(args, stderr)
	if errors.Is(err, errHelp) {
		return exitOK
	}
	if err != nil {
		fmt.Fprintln(stderr, "apk-dl:", err)
		return exitUsage
	}
	if o.login {
		return login(o, getenv, stderr)
	}
	pkg, err := packageID(o.appURL)
	if err != nil {
		fmt.Fprintln(stderr, "apk-dl:", err)
		return exitUsage
	}
	if err := validateOutput(o.output); err != nil {
		fmt.Fprintln(stderr, "apk-dl:", err)
		return exitUsage
	}
	cr, err := credentials(o, getenv)
	if err != nil {
		fmt.Fprintln(stderr, "apk-dl:", err)
		return exitUsage
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	c := newClient(nil)
	if o.verbose {
		c.verbose = func(format string, args ...any) {
			fmt.Fprintf(stderr, "apk-dl: "+format+"\n", args...)
		}
	}
	c.device = defaultDevice(o.sdk)

	if err := c.login(ctx, cr); err != nil {
		return fail(stderr, err)
	}
	info, err := c.details(ctx, pkg)
	if err != nil {
		return fail(stderr, err)
	}
	if !info.Free {
		fmt.Fprintf(stderr, "apk-dl: %s is a paid app; apk-dl only downloads free apps\n", pkg)
		return exitError
	}
	dl, err := c.acquireDelivery(ctx, pkg, info.VersionCode)
	if err != nil {
		return fail(stderr, err)
	}
	var verifier func(path string, files []remoteFile) error
	if o.verify {
		// One signer set for the whole app; every split must agree with the base.
		var baseSet string
		verifier = func(path string, files []remoteFile) error {
			return checkSignature(ctx, path, files, info, &baseSet, stderr)
		}
	}
	written, err := saveAPK(ctx, o.output, dl, c.http, stderr, verifier)
	if err != nil {
		return fail(stderr, err)
	}

	version := info.VersionName
	if version == "" {
		version = fmt.Sprint(info.VersionCode)
	}
	kind := "APK"
	if n := len(dl.splits); n > 0 {
		plural := "s"
		if n == 1 {
			plural = ""
		}
		kind = fmt.Sprintf("app-bundle archive of base + %d split%s", n, plural)
		if !strings.EqualFold(filepath.Ext(o.output), ".apks") {
			// The name says .apk, the content is a ZIP of several APKs. Say so
			// rather than let the extension mislead.
			fmt.Fprintf(stderr, "apk-dl: note: %s is a ZIP of %d APKs, not one installable APK; install with 'adb install-multiple' or rename to .apks\n",
				o.output, n+1)
		}
	}
	fmt.Fprintf(stderr, "apk-dl: wrote %s (%s %s, %s, %s)\n", o.output, orFallback(info.Title, pkg), version, kind, humanBytes(written))
	return exitOK
}

// login runs the -login mode: exchange a one-shot OAuth token for the account's
// long-lived AAS token, prove it works, and store it.
func login(o *options, getenv func(string) string, stderr io.Writer) int {
	email := firstNonEmpty(o.email, getenv("APKDL_EMAIL"))
	// Signing in with a browser is the normal path. A token pasted into
	// APKDL_OAUTH_TOKEN is still honoured for headless machines.
	oauth := strings.TrimSpace(getenv("APKDL_OAUTH_TOKEN"))
	if oauth != "" && !strings.HasPrefix(oauth, "oauth2_") {
		fmt.Fprintf(stderr, "apk-dl: that is not a Play OAuth token%s\n", hintNotOAuth(oauth))
		fmt.Fprintln(stderr, "  drop APKDL_OAUTH_TOKEN to sign in with a browser instead")
		return exitUsage
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	c := newClient(nil)
	if o.verbose {
		c.verbose = func(format string, args ...any) {
			fmt.Fprintf(stderr, "apk-dl: "+format+"\n", args...)
		}
	}
	c.device = defaultDevice(o.sdk)

	// The OAuth token is single-use: the exchange below spends it. Everything
	// that could refuse must therefore happen first, and whatever comes back
	// must be saved before anything else can fail.
	path, err := configPath(getenv)
	if err != nil {
		return fail(stderr, err)
	}
	if err := checkStorable(path, o.force); err != nil {
		return fail(stderr, err)
	}
	if err := checkStorable(emailPath(path), true); err != nil {
		return fail(stderr, err)
	}

	if oauth == "" {
		oauth, err = loginViaBrowser(ctx, o, stderr)
		if err != nil {
			return fail(stderr, err)
		}
	}

	token, account, err := c.requestAAS(ctx, email, oauth)
	if err != nil {
		return fail(stderr, err)
	}
	// Persist the token as the very first thing after the exchange. Google does
	// not always echo the account, and any later check could fail; neither may
	// cost a token that a spent OAuth token bought.
	if err := storeSecret(path, token, o.force); err != nil {
		return fail(stderr, err)
	}
	if email != "" && account != "" && !strings.EqualFold(email, account) {
		fmt.Fprintf(stderr, "apk-dl: signed in as %s, not %s; storing the account that actually signed in\n", account, email)
	}
	email = firstNonEmpty(account, email)
	if email == "" {
		fmt.Fprintf(stderr, "apk-dl: token stored in %s, but Google did not say which account it belongs to\n", path)
		fmt.Fprintln(stderr, "apk-dl: downloads need the account name; pass -e EMAIL or set APKDL_EMAIL")
		return exitError
	}
	if err := storeSecret(emailPath(path), email, true); err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stderr, "apk-dl: stored a Play token for %s in %s\n", email, path)

	if err := c.login(ctx, creds{email: email, token: token}); err != nil {
		fmt.Fprintf(stderr, "apk-dl: token stored, but Play refused it in a test request: %s\n", explain(err))
		fmt.Fprintln(stderr, "apk-dl: retry a download later; if it keeps failing, run 'apk-dl -login -force' with a fresh OAuth token")
		return exitError
	}
	fmt.Fprintf(stderr, "apk-dl: downloads now need no credentials in the environment\n")
	return exitOK
}

// googleSessionCookies are the names Google uses for account sessions. A value
// offered to -login that is one of these (or a Cookie header containing one) is
// a session takeover risk, not a credential apk-dl can use.
var googleSessionCookies = []string{
	"SID", "HSID", "SSID", "APISID", "SAPISID", "SIDCC",
	"__SECURE-1PSID", "__SECURE-3PSID", "__SECURE-OSID",
	"__SECURE-1PAPISID", "__SECURE-3PAPISID",
	"__SECURE-1PSIDTS", "__SECURE-3PSIDTS",
	"__SECURE-1PSIDCC", "__SECURE-3PSIDCC",
}

// hintNotOAuth names what a rejected -login value looks like, since pasting a
// browser session is the usual mistake. It never echoes any part of the value
// beyond a recognised cookie name: whatever it is, it was offered as a secret.
func hintNotOAuth(value string) string {
	upper := strings.ToUpper(value)
	for _, name := range googleSessionCookies {
		switch {
		case strings.HasPrefix(upper, name+"="):
			return ": " + name + " is a Google account session cookie, not a Play credential" +
				" — sign out of all devices if you pasted it anywhere"
		case strings.Contains(upper, "; "+name+"="), strings.Contains(upper, ";"+name+"="):
			return ": this is a Cookie header containing " + name +
				", a Google account session, not a Play credential — sign out of all devices now"
		}
	}
	return ""
}

func fail(stderr io.Writer, err error) int {
	if errors.Is(err, context.Canceled) {
		fmt.Fprintln(stderr, "apk-dl: interrupted; no APK was written")
	} else {
		fmt.Fprintln(stderr, "apk-dl:", explain(err))
	}
	return exitError
}

// explain appends the action a user needs for the failure they can fix.
func explain(err error) string {
	if strings.Contains(err.Error(), "DF-DFERH-01") {
		return err.Error() + "\n  note: DF-DFERH-01 is Play's catch-all; it most often means this client's request shape" +
			"\n  or captured capability blobs are out of date, not that the token is wrong." +
			"\n  fix: try again once; if it persists, check the Play request shape and refresh dfe.go (see README)"
	}
	switch {
	case errors.Is(err, errOAuth):
		return err.Error() + "\n  fix: open https://accounts.google.com/EmbeddedSetup, sign in, and copy a new oauth_token cookie"
	case errors.Is(err, errAuth):
		return err.Error() + "\n  fix: supply a fresh AAS token for that account in APKDL_TOKEN, or set -auth for an AUTH token"
	case errors.Is(err, context.DeadlineExceeded):
		return err.Error() + "\n  fix: Play did not answer in time; retry, and check network connectivity"
	default:
		return err.Error()
	}
}

// packageID extracts and validates the package ID of a Play Store URL. Any
// other host is rejected rather than guessed at.
func packageID(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid Play URL: %w", err)
	}
	if u.Scheme != "https" {
		return "", fmt.Errorf("invalid Play URL %q: expected https://play.google.com/store/apps/details?id=..., got scheme %q", raw, u.Scheme)
	}
	if !strings.EqualFold(u.Host, "play.google.com") {
		return "", fmt.Errorf("invalid Play URL %q: host must be play.google.com, got %q", raw, u.Host)
	}
	if path := strings.TrimSuffix(u.Path, "/"); path != "/store/apps/details" {
		return "", fmt.Errorf("invalid Play URL %q: expected path /store/apps/details, got %q", raw, u.Path)
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", fmt.Errorf("invalid Play URL query: %w", err)
	}
	ids, ok := query["id"]
	if !ok || len(ids) != 1 {
		return "", fmt.Errorf("invalid Play URL %q: expected exactly one id=... parameter", raw)
	}
	pkg := strings.TrimSpace(ids[0])
	if err := checkPackageID(pkg); err != nil {
		return "", err
	}
	return pkg, nil
}

// androidPackage matches Android's package naming rules: dot-separated
// segments, each starting with a letter.
var androidPackage = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`)

func checkPackageID(pkg string) error {
	if pkg == "" {
		return errors.New("the Play URL has an empty id parameter")
	}
	if len(pkg) > 255 {
		return fmt.Errorf("invalid package ID: %d characters exceeds Android's 255-character limit", len(pkg))
	}
	if !androidPackage.MatchString(pkg) {
		return fmt.Errorf("invalid package ID %q: expected dot-separated segments starting with a letter, e.g. com.bitwarden.vault", pkg)
	}
	return nil
}

// validateOutput rejects paths that cannot become an APK file, before any
// network work happens.
func validateOutput(path string) error {
	// .apk is one APK; .apks is the ZIP container of an app-bundle's base and
	// splits, which is what a bundle delivery produces.
	switch ext := strings.ToLower(filepath.Ext(path)); ext {
	case ".apk", ".apks":
	default:
		return fmt.Errorf("output %q must end in .apk (or .apks for an app bundle)", path)
	}
	if info, err := os.Stat(path); err == nil {
		if info.IsDir() {
			return fmt.Errorf("output %q is an existing directory", path)
		}
		return fmt.Errorf("output %q already exists; refusing to overwrite it", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cannot check output %q: %w", path, err)
	}
	dir := filepath.Dir(path)
	info, err := os.Stat(dir)
	switch {
	case err == nil && !info.IsDir():
		return fmt.Errorf("output directory %q is not a directory", dir)
	case err != nil && !errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("cannot check output directory %q: %w", dir, err)
	case errors.Is(err, os.ErrNotExist):
		// Create it: "apks/app.apk" is a reasonable thing to type.
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("cannot create output directory %q: %w", dir, err)
		}
	}
	return nil
}

// credentials reads the account token from the environment, never from the
// command line, so it stays out of the shell history and process list.
func credentials(o *options, getenv func(string) string) (creds, error) {
	email := firstNonEmpty(o.email, getenv("APKDL_EMAIL"))
	if email == "" {
		// -login also stores the email beside the token, so a later run with no
		// environment at all still knows whose token it is using.
		if path, err := configPath(getenv); err == nil {
			if raw, err := os.ReadFile(emailPath(path)); err == nil {
				email = strings.TrimSpace(string(raw))
			}
		}
	}
	token := getenv("APKDL_TOKEN")
	if o.tokenFile != "" {
		raw, err := os.ReadFile(o.tokenFile)
		if err != nil {
			return creds{}, fmt.Errorf("cannot read token file %q: %w", o.tokenFile, err)
		}
		token = string(raw)
	} else if f := getenv("APKDL_TOKEN_FILE"); f != "" {
		raw, err := os.ReadFile(f)
		if err != nil {
			return creds{}, fmt.Errorf("cannot read token file %q: %w", f, err)
		}
		token = string(raw)
	} else if path, err := configPath(getenv); err == nil {
		// The token -login stored is the normal source after the first run.
		if raw, err := os.ReadFile(path); err == nil {
			token = string(raw)
		}
	}
	token = strings.TrimSpace(token)
	if email == "" || token == "" {
		return creds{}, errors.New(`Play requires a signed-in account.
  fix: run 'apk-dl -login' once to store this account's token, or set APKDL_EMAIL and APKDL_TOKEN (APKDL_TOKEN_FILE)
  see README.md "Credentials"`)
	}
	return creds{email: email, token: token, isAUTH: o.authToken}, nil
}

// splitNames lists the split names for an error message.
func splitNames(splits []remoteFile) string {
	names := make([]string, 0, len(splits))
	for _, sp := range splits {
		names = append(names, strings.TrimSuffix(strings.TrimPrefix(sp.name, "split_"), ".apk"))
	}
	return strings.Join(names, ", ")
}

func orFallback(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
