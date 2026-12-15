// Command apk-dl downloads an Android APK from the Google Play Store.
//
//	apk-dl -o com.bitwarden.vault.apk 'https://play.google.com/store/apps/details?id=com.x8bit.bitwarden&pli=1'
//
// Play serves apps only to an authenticated Play client. apk-dl needs a Google
// account email and a Play token in APKDL_EMAIL and APKDL_TOKEN (or
// APKDL_TOKEN_FILE). See README.md for how to obtain the token, and for the
// terms-of-service constraints that apply to using it.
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
	output    string
	appURL    string
	email     string
	tokenFile string
	authToken bool
	verbose   bool
	sdk       int
}

func parseFlags(args []string, stderr io.Writer) (*options, error) {
	o := &options{}
	fs := flag.NewFlagSet("apk-dl", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.output, "o", "", "write the APK to this file (required)")
	fs.StringVar(&o.email, "e", "", "Google account email (default $APKDL_EMAIL)")
	fs.StringVar(&o.tokenFile, "t", "", "file containing the Play token (default $APKDL_TOKEN_FILE, else $APKDL_TOKEN)")
	fs.BoolVar(&o.authToken, "auth", false, "treat the token as a short-lived AUTH token instead of an AAS token")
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
	written, err := saveAPK(ctx, o.output, dl, c.http, stderr)
	if err != nil {
		return fail(stderr, err)
	}

	version := info.VersionName
	if version == "" {
		version = fmt.Sprint(info.VersionCode)
	}
	fmt.Fprintf(stderr, "apk-dl: wrote %s (%s %s, %s)\n", o.output, orFallback(info.Title, pkg), version, humanBytes(written))
	return exitOK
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
		return err.Error() + "\n  note: DF-DFERH-01 is Play's catch-all for a stale session or stale client headers." +
			"\n  fix: retry with a fresh AAS token; if it persists, refresh dfe.go from a current Play client (see README)"
	}
	switch {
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
	ext := strings.ToLower(filepath.Ext(path))
	if ext != ".apk" {
		return fmt.Errorf("output %q must end in .apk", path)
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
	if err != nil {
		return fmt.Errorf("output directory %q does not exist: %w", dir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("output directory %q is not a directory", dir)
	}
	return nil
}

// credentials reads the account token from the environment, never from the
// command line, so it stays out of the shell history and process list.
func credentials(o *options, getenv func(string) string) (creds, error) {
	email := firstNonEmpty(o.email, getenv("APKDL_EMAIL"))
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
	}
	token = strings.TrimSpace(token)
	if email == "" || token == "" {
		return creds{}, errors.New(`Play requires a signed-in account: set APKDL_EMAIL and APKDL_TOKEN (or APKDL_TOKEN_FILE)
  an AAS token is a long-lived Play token for that account; see README.md "Credentials"`)
	}
	return creds{email: email, token: token, isAUTH: o.authToken}, nil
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
