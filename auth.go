package main

// Play credentials: turning a one-shot OAuth token into a long-lived AAS token,
// and finding the stored token on later runs.
//
// The OAuth token is the oauth_token cookie (oauth2_4/...) that Google's
// EmbeddedSetup page sets once after you sign in. It is single-use. Exchanging
// it here yields the AAS token that every later run actually needs.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// errOAuth marks a rejected one-shot OAuth token: the -login fix, not the
// download fix, is the one that applies.
var errOAuth = errors.New("Google rejected the OAuth token")

// configPath is where -login stores the token: $APKDL_CONFIG, then
// $XDG_CONFIG_HOME/apk-dl/token, then ~/.config/apk-dl/token.
func configPath(getenv func(string) string) (string, error) {
	if p := getenv("APKDL_CONFIG"); p != "" {
		return p, nil
	}
	if dir := getenv("XDG_CONFIG_HOME"); dir != "" {
		return filepath.Join(dir, "apk-dl", "token"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot locate a config directory: %w", err)
	}
	return filepath.Join(home, ".config", "apk-dl", "token"), nil
}

// emailPath is the account email stored next to the token, so later runs need
// neither APKDL_EMAIL nor a flag.
func emailPath(tokenPath string) string {
	return filepath.Join(filepath.Dir(tokenPath), "email")
}

// requestAAS exchanges a single-use OAuth token for the account's long-lived
// AAS token. This is the same token= exchange the Play Store's account manager
// performs; Google rejects it once the OAuth token has been spent.
//
// The email may be empty: Google then answers with the account the token
// belongs to, which is what lets `-login` work with no input beyond signing in.
// The returned account is the authoritative one.
func (c *client) requestAAS(ctx context.Context, email, oauthToken string) (token, account string, err error) {
	form := url.Values{
		"Email":                        {email},
		"Token":                        {oauthToken},
		"service":                      {"ac2dm"},
		"app":                          {"com.google.android.gms"},
		"callerPkg":                    {"com.google.android.gms"},
		"callerSig":                    {playClientSig},
		"client_sig":                   {playClientSig},
		"google_play_services_version": {strconv.FormatInt(c.device.gsfVersion, 10)},
		"sdk_version":                  {strconv.Itoa(c.device.sdk)},
		"device_country":               {"us"},
		"lang":                         {"en"},
		"add_account":                  {"1"},
		"get_accountid":                {"1"},
		"ACCESS_TOKEN":                 {"1"},
		"droidguard_results":           {"null"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, authURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "GoogleAuth/1.4")
	req.Header.Set("app", "com.google.android.gms")

	c.logf("auth: exchanging the OAuth token for an AAS token")
	res, err := c.http.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("auth: %w", err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return "", "", fmt.Errorf("auth: reading response: %w", err)
	}
	values := parseForm(string(raw))
	if problem := values.Get("Error"); problem != "" {
		return "", "", fmt.Errorf("%w: %s; the sign-in token is single-use, so sign in again", errOAuth, problem)
	}
	token = firstNonEmpty(values.Get("Token"), values.Get("token"))
	if token == "" {
		return "", "", fmt.Errorf("auth: no AAS token in the reply (HTTP %d): %s", res.StatusCode, truncate(string(raw), 200))
	}
	return token, strings.TrimSpace(values.Get("Email")), nil
}

// checkStorable reports whether a secret can be written to path, without
// touching it. It runs before any network work so a refusal cannot strand a
// value that is expensive or impossible to get again.
func checkStorable(path string, force bool) error {
	if _, err := os.Stat(path); err == nil {
		if !force {
			return fmt.Errorf("%s already exists; pass -force to replace it", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cannot check %s: %w", path, err)
	}
	if info, err := os.Stat(filepath.Dir(path)); err == nil && !info.IsDir() {
		return fmt.Errorf("%s is not a directory", filepath.Dir(path))
	}
	return nil
}

// storeSecret writes a secret 0600, creating its directory 0700. The file is
// replaced atomically; an existing one is only replaced on request.
func storeSecret(path, secret string, force bool) error {
	if err := checkStorable(path, force); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("cannot create %s: %w", filepath.Dir(path), err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".token-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(secret + "\n"); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("cannot write %s: %w", path, err)
	}
	return nil
}
