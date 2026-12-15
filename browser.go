package main

// Browser-driven login.
//
// Google issues the one-shot Play OAuth token (the oauth_token cookie) only
// during an interactive sign-in. Rather than ask the user to fish it out of
// devtools, apk-dl opens a browser at Google's EmbeddedSetup page, lets the
// user sign in, and reads the cookie out of the browser's own store.
//
// The browser runs with a throwaway profile that is deleted afterwards, so the
// user's normal browser profile and its session are never touched.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/storage"
	"github.com/chromedp/chromedp"
)

const loginStartURL = "https://accounts.google.com/EmbeddedSetup"

// loginViaBrowser opens a browser, waits for the user to sign in to Google, and
// returns the oauth_token cookie the sign-in sets. No other input is needed.
func loginViaBrowser(ctx context.Context, o *options, stderr io.Writer) (string, error) {
	profile, err := os.MkdirTemp("", "apk-dl-login-")
	if err != nil {
		return "", fmt.Errorf("cannot create a temporary browser profile: %w", err)
	}
	defer os.RemoveAll(profile)

	opts := append([]chromedp.ExecAllocatorOption{},
		chromedp.NoFirstRun,
		chromedp.NoDefaultBrowserCheck,
		chromedp.VisibleWindow,
		chromedp.UserDataDir(profile),
		chromedp.WindowSize(1040, 800),
		chromedp.Flag("disable-blink-features", "AutomationControlled"),
	)
	if o.browser != "" {
		opts = append(opts, chromedp.ExecPath(o.browser))
	}
	allocCtx, cancelAlloc := chromedp.NewExecAllocator(ctx, opts...)
	defer cancelAlloc()
	browserCtx, cancelBrowser := chromedp.NewContext(allocCtx)
	defer cancelBrowser()

	fmt.Fprintln(stderr, "apk-dl: opening a browser to sign in to Google")
	fmt.Fprintf(stderr, "apk-dl: if no window appears, open %s yourself and rerun with APKDL_OAUTH_TOKEN\n", loginStartURL)
	if o.verbose {
		fmt.Fprintf(stderr, "apk-dl: driving %s\n", orFallback(o.browser, "the first Chrome/Chromium on PATH"))
	}
	if err := chromedp.Do(browserCtx, chromedp.Navigate(loginStartURL)); err != nil {
		return "", fmt.Errorf("cannot start a browser for sign-in: %w\n  fix: pass -browser /path/to/chrome, or set APKDL_OAUTH_TOKEN", err)
	}

	deadline := time.Now().Add(o.loginTimeout)
	for {
		token, err := readOAuthCookie(browserCtx)
		if token != "" {
			return token, nil
		}
		if err != nil && errors.Is(err, errBrowserGone) {
			return "", errors.New("the browser window closed before sign-in finished")
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("no sign-in after %s\n  fix: rerun -login, or set APKDL_OAUTH_TOKEN from a sign-in you complete yourself", o.loginTimeout)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// errBrowserGone means the user closed the window; polling cannot recover.
var errBrowserGone = errors.New("browser window closed")

// readOAuthCookie reads Google's cookie store and returns the sign-in token.
func readOAuthCookie(ctx context.Context) (string, error) {
	act := chromedp.Action[[]*network.Cookie](func(ctx context.Context, t *chromedp.Target) ([]*network.Cookie, error) {
		res, err := cdp.Call(ctx, t, storage.GetCookies, storage.GetCookiesParams{})
		if err != nil {
			return nil, err
		}
		return res.Cookies, nil
	})
	cookies, err := chromedp.Run(ctx, act)
	if err != nil {
		if errors.Is(err, chromedp.ErrTargetDetached) {
			return "", errBrowserGone
		}
		return "", err
	}
	return findOAuthToken(cookies), nil
}

// findOAuthToken picks the Play sign-in token out of a cookie jar. Google sets
// oauth_token on both accounts.google.com and .google.com; either carries the
// same one-shot value, and only values shaped like oauth2_* are usable.
func findOAuthToken(cookies []*network.Cookie) string {
	for _, c := range cookies {
		if c == nil || c.Name != "oauth_token" {
			continue
		}
		if !strings.HasPrefix(c.Value, "oauth2_") {
			continue
		}
		if domain := strings.TrimPrefix(c.Domain, "."); domain == "google.com" || domain == "accounts.google.com" {
			return c.Value
		}
	}
	return ""
}
