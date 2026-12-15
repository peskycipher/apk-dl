package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/chromedp/cdproto/network"
	"github.com/peskycipher/apk-dl/internal/gplay"
	"google.golang.org/protobuf/proto"
)

const testURL = "https://play.google.com/store/apps/details?id=com.x8bit.bitwarden&pli=1"

// TestMain keeps every test away from the real ~/.config: without this, any
// test that forgets APKDL_CONFIG would read or write the user's stored token.
func TestMain(m *testing.M) {
	home, err := os.MkdirTemp("", "apk-dl-home-")
	if err != nil {
		panic(err)
	}
	os.Setenv("HOME", home)
	os.Setenv("XDG_CONFIG_HOME", "")
	code := m.Run()
	os.RemoveAll(home)
	os.Exit(code)
}

// envOf is a getenv stand-in over a fixed map; an unset key is empty.
func envOf(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestPackageID(t *testing.T) {
	for _, tc := range []struct {
		name, url, want string
		wantErr         bool
	}{
		{"bitwarden example", testURL, "com.x8bit.bitwarden", false},
		{"plain", "https://play.google.com/store/apps/details?id=com.bitwarden.vault", "com.bitwarden.vault", false},
		{"trailing slash", "https://play.google.com/store/apps/details/?id=com.a.b", "com.a.b", false},
		{"uppercase host", "https://PLAY.GOOGLE.COM/store/apps/details?id=com.a.b", "com.a.b", false},
		{"http rejected", "http://play.google.com/store/apps/details?id=com.a.b", "", true},
		{"lookalike host", "https://play.google.com.evil.test/store/apps/details?id=com.a.b", "", true},
		{"wrong path", "https://play.google.com/store/apps/details2?id=com.a.b", "", true},
		{"play store page without id", "https://play.google.com/store/apps/details", "", true},
		{"two ids", "https://play.google.com/store/apps/details?id=com.a.b&id=com.c.d", "", true},
		{"empty id", "https://play.google.com/store/apps/details?id=", "", true},
		{"single segment", "https://play.google.com/store/apps/details?id=bitwarden", "", true},
		{"leading digit", "https://play.google.com/store/apps/details?id=7com.a", "", true},
		{"dash segment", "https://play.google.com/store/apps/details?id=com.bit-warden", "", true},
		{"path traversal", "https://play.google.com/store/apps/details?id=../../etc", "", true},
		{"not a url", "not a url", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := packageID(tc.url)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("packageID(%q) = %q, want an error", tc.url, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("packageID(%q): %v", tc.url, err)
			}
			if got != tc.want {
				t.Fatalf("packageID(%q) = %q, want %q", tc.url, got, tc.want)
			}
		})
	}
}

func TestValidateOutput(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "taken.apk")
	if err := os.WriteFile(existing, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		path string
		ok   bool
	}{
		{"fresh apk", filepath.Join(dir, "ok.apk"), true},
		{"uppercase extension", filepath.Join(dir, "OK.APK"), true},
		{"no extension", filepath.Join(dir, "ok"), false},
		{"wrong extension", filepath.Join(dir, "ok.zip"), false},
		{"existing file", existing, false},
		{"existing directory as file", dir, false},
		{"missing directory", filepath.Join(dir, "nope", "ok.apk"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateOutput(tc.path)
			if tc.ok && err != nil {
				t.Fatalf("validateOutput(%q): %v", tc.path, err)
			}
			if !tc.ok && err == nil {
				t.Fatalf("validateOutput(%q) succeeded, want an error", tc.path)
			}
		})
	}
}

func TestCredentials(t *testing.T) {
	env := map[string]string{"APKDL_EMAIL": "a@b.c", "APKDL_TOKEN": "  tok\n"}
	got := func(k string) string { return env[k] }

	cr, err := credentials(&options{}, got)
	if err != nil {
		t.Fatal(err)
	}
	if cr.email != "a@b.c" || cr.token != "tok" {
		t.Fatalf("got %+v, want trimmed token and env email", cr)
	}
	if _, err := credentials(&options{}, func(string) string { return "" }); err == nil {
		t.Fatal("credentials() succeeded without an account, want an error")
	}

	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("filetok"), 0o600); err != nil {
		t.Fatal(err)
	}
	cr, err = credentials(&options{tokenFile: file}, got)
	if err != nil {
		t.Fatal(err)
	}
	if cr.token != "filetok" {
		t.Fatalf("token = %q, want the token file's contents to win", cr.token)
	}
	if _, err := credentials(&options{tokenFile: filepath.Join(t.TempDir(), "missing")}, got); err == nil {
		t.Fatal("credentials() succeeded with a missing token file, want an error")
	}
}

func TestHumanBytes(t *testing.T) {
	for _, tc := range []struct {
		n    int64
		want string
	}{
		{0, "0 B"}, {999, "999 B"}, {1024, "1.0 KiB"}, {1536, "1.5 KiB"},
		{20 << 20, "20.0 MiB"}, {3 << 30, "3.0 GiB"},
	} {
		if got := humanBytes(tc.n); got != tc.want {
			t.Errorf("humanBytes(%d) = %q, want %q", tc.n, got, tc.want)
		}
	}
}

// fakePlay is a stand-in Play service: same endpoints, same protobuf envelopes.
type fakePlay struct {
	*httptest.Server
	apk        []byte
	paid       bool
	badToken   bool
	mutate     func(*gplay.AndroidAppDeliveryData)
	split      bool // serve an app-bundle style split set instead of one APK
	tocFail    bool // reject the post-login toc call
	noEmail    bool // AAS reply omits the account, as Google sometimes does
	noVersion  bool // details omits versionCode, as an outdated client sees it
	purchases  int
	exchanges  int // how many times the single-use OAuth token was spent
	mu         sync.Mutex
	downloaded bool
	purchased  bool
	purchase   struct {
		query, contentType string
		form               url.Values
	}
	gotCookie string
}

func newFakePlay(t *testing.T) *fakePlay {
	f := &fakePlay{apk: []byte("PK\x03\x04" + strings.Repeat("apk-bytes", 128))}
	mux := http.NewServeMux()
	f.Server = httptest.NewServer(mux)

	writeWrapper := func(w http.ResponseWriter, wrapper *gplay.ResponseWrapper) {
		raw, err := proto.Marshal(wrapper)
		if err != nil {
			t.Errorf("marshal: %v", err)
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.Write(raw)
	}

	mux.HandleFunc("/checkin", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-protobuf" {
			t.Errorf("checkin got %s %s", r.Method, r.Header.Get("Content-Type"))
		}
		var req gplay.AndroidCheckinRequest
		body, _ := readAll(r)
		if err := proto.Unmarshal(body, &req); err != nil {
			t.Errorf("checkin request does not parse: %v", err)
		}
		if req.GetDeviceConfiguration().GetNativePlatform()[0] != "arm64-v8a" {
			t.Errorf("checkin lost the ABI list: %v", req.GetDeviceConfiguration().GetNativePlatform())
		}
		raw, _ := proto.Marshal(&gplay.AndroidCheckinResponse{
			AndroidId:                     proto.Uint64(0x1234567890),
			DeviceCheckinConsistencyToken: proto.String("consistency"),
		})
		w.Write(raw)
	})

	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.PostForm.Get("service") == "ac2dm" {
			f.mu.Lock()
			f.exchanges++
			f.mu.Unlock()
			// AAS exchange: one-shot OAuth token in, long-lived AAS out.
			// Google identifies the account from the token; an empty Email is
			// what -login sends when it has not been told one.
			if r.PostForm.Get("Token") != "oauth2_4/test" {
				fmt.Fprint(w, "Error=BadAuthentication\n")
				return
			}
			fmt.Fprint(w, "Token=aas-token\n")
			if !f.noEmail {
				fmt.Fprint(w, "Email=user@example.com\n")
			}
			return
		}
		if f.badToken || r.PostForm.Get("Token") != "aas-token" {
			fmt.Fprint(w, "Error=BadAuthentication\n")
			return
		}
		fmt.Fprint(w, "SID=x\nAuth=auth-token\nLSID=y\n")
	})

	mux.HandleFunc("/fdfe/uploadDeviceConfig", func(w http.ResponseWriter, r *http.Request) {
		writeWrapper(w, &gplay.ResponseWrapper{Payload: &gplay.Payload{
			UploadDeviceConfigResponse: &gplay.UploadDeviceConfigResponse{UploadDeviceConfigToken: proto.String("cfg")},
		}})
	})

	mux.HandleFunc("/fdfe/toc", func(w http.ResponseWriter, r *http.Request) {
		if f.tocFail {
			w.Header().Set("Content-Type", "application/x-protobuf")
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		if r.Header.Get("Authorization") != "Bearer auth-token" {
			t.Errorf("toc sent Authorization %q", r.Header.Get("Authorization"))
		}
		writeWrapper(w, &gplay.ResponseWrapper{Payload: &gplay.Payload{
			TocResponse: &gplay.TocResponse{Cookie: proto.String("dfe-cookie")},
		}})
	})

	mux.HandleFunc("/fdfe/details", func(w http.ResponseWriter, r *http.Request) {
		if doc := r.URL.Query().Get("doc"); doc != "com.x8bit.bitwarden" {
			t.Errorf("details doc = %q", doc)
		}
		micros := proto.Int64(0)
		if f.paid {
			micros = proto.Int64(4990000)
		}
		writeWrapper(w, &gplay.ResponseWrapper{Payload: &gplay.Payload{
			DetailsResponse: &gplay.DetailsResponse{Item: &gplay.Item{
				Title:   proto.String("Bitwarden Password Manager"),
				Creator: proto.String("Bitwarden Inc."),
				Offer:   []*gplay.Offer{{Micros: micros, CurrencyCode: proto.String("USD")}},
				Details: &gplay.DocumentDetails{AppDetails: &gplay.AppDetails{
					PackageName:      proto.String("com.x8bit.bitwarden"),
					DeveloperName:    proto.String("Bitwarden"),
					VersionCode:      versionCode(f.noVersion),
					VersionString:    proto.String("2024.12.3"),
					InstallationSize: proto.Int64(int64(len(f.apk))),
				}},
			}},
		}})
	})

	mux.HandleFunc("/fdfe/delivery", func(w http.ResponseWriter, r *http.Request) {
		sum := sha256.Sum256(f.apk)
		data := &gplay.AndroidAppDeliveryData{
			DownloadUrl:  proto.String(f.URL + "/apk"),
			DownloadSize: proto.Int64(int64(len(f.apk))),
			Sha256:       proto.String(hex.EncodeToString(sum[:])),
			DownloadAuthCookie: []*gplay.HttpCookie{
				{Name: proto.String("MarketDA"), Value: proto.String("da-cookie")},
			},
		}
		if f.split {
			// Separate artifacts, as Play serves an app bundle.
			// Play's app-bundle answer: a base APK plus the files an install
			// additionally needs, none of them implied by the base alone.
			data.SplitDeliveryData = []*gplay.SplitDeliveryData{
				{Name: proto.String("config.arm64_v8a"), DownloadUrl: proto.String(f.URL + "/apk")},
				{Name: proto.String("config.xxhdpi"), DownloadUrl: proto.String(f.URL + "/apk")},
			}
		}
		if r.URL.Query().Get("dtok") == "" {
			// First call: not acquired yet, so Play hands out no URL. That is
			// what makes apk-dl run the purchase round trip.
			f.mu.Lock()
			f.purchased = false
			f.mu.Unlock()
			writeWrapper(w, &gplay.ResponseWrapper{Payload: &gplay.Payload{
				DeliveryResponse: &gplay.DeliveryResponse{Status: proto.Int32(1)},
			}})
			return
		}
		f.mu.Lock()
		f.purchased = true
		f.mu.Unlock()
		if f.mutate != nil {
			f.mutate(data)
		}
		writeWrapper(w, &gplay.ResponseWrapper{Payload: &gplay.Payload{
			DeliveryResponse: &gplay.DeliveryResponse{
				Status:          proto.Int32(1),
				AppDeliveryData: data,
			},
		}})
	})

	mux.HandleFunc("/fdfe/purchase", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.purchases++
		f.mu.Unlock()
		// Read the body now: the server closes it once the handler returns.
		r.ParseForm()
		f.mu.Lock()
		f.purchase.query = r.URL.RawQuery
		f.purchase.contentType = r.Header.Get("Content-Type")
		f.purchase.form = r.PostForm
		f.mu.Unlock()
		writeWrapper(w, &gplay.ResponseWrapper{Payload: &gplay.Payload{
			BuyResponse: &gplay.BuyResponse{EncodedDeliveryToken: proto.String("delivery-token")},
		}})
	})

	mux.HandleFunc("/apk", func(w http.ResponseWriter, r *http.Request) {
		if ck, err := r.Cookie("MarketDA"); err == nil {
			f.gotCookie = ck.Value
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(f.apk)))
		w.Write(f.apk)
		f.mu.Lock()
		f.downloaded = true
		f.mu.Unlock()
	})
	t.Cleanup(f.Close)
	return f
}

// versionCode returns nil when the fake should omit the field entirely.
func versionCode(omit bool) *int32 {
	if omit {
		return nil
	}
	return proto.Int32(20241234)
}

func readAll(r *http.Request) ([]byte, error) {
	defer r.Body.Close()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(r.Body); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// withFakePlay points the client at a fake Play service for one test.
func withFakePlay(t *testing.T, f *fakePlay) {
	oldCheckin, oldAuth, oldBase, oldDelivery := checkinURL, authURL, fdfeBaseURL, deliveryBaseURL
	checkinURL = f.URL + "/checkin"
	authURL = f.URL + "/auth"
	fdfeBaseURL = f.URL + "/fdfe/"
	deliveryBaseURL = f.URL + "/fdfe/"
	t.Cleanup(func() {
		checkinURL, authURL, fdfeBaseURL, deliveryBaseURL = oldCheckin, oldAuth, oldBase, oldDelivery
	})
}

func testEnv(config string) func(string) string {
	return envOf(map[string]string{
		"APKDL_EMAIL": "user@example.com", "APKDL_TOKEN": "aas-token", "APKDL_CONFIG": config,
	})
}

func TestRunDownloadsAPK(t *testing.T) {
	f := newFakePlay(t)
	withFakePlay(t, f)

	out := filepath.Join(t.TempDir(), "com.bitwarden.vault.apk")
	var stderr bytes.Buffer
	code := run([]string{"-o", out, testURL}, testEnv(freshConfig(t)), &stderr)
	if code != exitOK {
		t.Fatalf("exit %d, want 0; stderr:\n%s", code, stderr.String())
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("output missing: %v", err)
	}
	if !bytes.Equal(got, f.apk) {
		t.Fatalf("output differs from the delivered APK (%d vs %d bytes)", len(got), len(f.apk))
	}
	if !f.purchased {
		t.Error("free app was not acquired before delivery, though Play handed out no URL first")
	}
	// Play reads purchase parameters from the form body; a query string there
	// is answered with DF-DFERH-01.
	if q := f.purchase.query; q != "" {
		t.Errorf("purchase sent parameters in the query string: %q", q)
	}
	if !strings.HasPrefix(f.purchase.contentType, "application/x-www-form-urlencoded") {
		t.Errorf("purchase Content-Type = %q, want a form body", f.purchase.contentType)
	}
	if f.purchase.form.Get("doc") != "com.x8bit.bitwarden" || f.purchase.form.Get("vc") == "" {
		t.Errorf("purchase form body = %v, want doc and vc", f.purchase.form)
	}
	if f.gotCookie != "da-cookie" {
		t.Errorf("download did not carry the delivery auth cookie, got %q", f.gotCookie)
	}
	for _, want := range []string{"apk-dl: 100%", "wrote " + out, "Bitwarden Password Manager 2024.12.3"} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("stderr lacks %q; got:\n%s", want, stderr.String())
		}
	}
	leftovers, _ := filepath.Glob(filepath.Join(filepath.Dir(out), ".*part*"))
	if len(leftovers) != 0 {
		t.Errorf("temporary files left behind: %v", leftovers)
	}
}

func TestRunFailures(t *testing.T) {
	for _, tc := range []struct {
		name  string
		args  func(dir string) []string
		setup func(*fakePlay)
		// env overrides the default test account; nil means "signed in".
		env      map[string]string
		wantExit int
		wantMsg  string
	}{
		{
			name:     "bad credentials",
			args:     func(dir string) []string { return []string{"-o", filepath.Join(dir, "a.apk"), testURL} },
			setup:    func(f *fakePlay) { f.badToken = true },
			wantExit: exitError,
			wantMsg:  "Google rejected the Play credentials",
		},
		{
			name:     "paid app",
			args:     func(dir string) []string { return []string{"-o", filepath.Join(dir, "a.apk"), testURL} },
			setup:    func(f *fakePlay) { f.paid = true },
			wantExit: exitError,
			wantMsg:  "paid app",
		},
		{
			name: "checksum mismatch",
			args: func(dir string) []string { return []string{"-o", filepath.Join(dir, "a.apk"), testURL} },
			setup: func(f *fakePlay) {
				f.mutate = func(d *gplay.AndroidAppDeliveryData) {
					d.Sha256 = proto.String(strings.Repeat("ab", 32))
				}
			},
			wantExit: exitError,
			wantMsg:  "checksum mismatch",
		},
		{
			name:     "missing credentials",
			args:     func(dir string) []string { return []string{"-o", filepath.Join(dir, "a.apk"), testURL} },
			env:      map[string]string{"APKDL_EMAIL": "", "APKDL_TOKEN": ""},
			wantExit: exitUsage,
			wantMsg:  "APKDL_TOKEN",
		},
		{
			name: "malformed url",
			args: func(dir string) []string {
				return []string{"-o", filepath.Join(dir, "a.apk"), "https://example.com/store/apps/details?id=com.a.b"}
			},
			wantExit: exitUsage,
			wantMsg:  "host must be play.google.com",
		},
		{
			name:     "not an apk name",
			args:     func(dir string) []string { return []string{"-o", filepath.Join(dir, "a.zip"), testURL} },
			wantExit: exitUsage,
			wantMsg:  "must end in .apk",
		},
		{
			name:     "missing output flag",
			args:     func(dir string) []string { return []string{testURL} },
			wantExit: exitUsage,
			wantMsg:  "-o",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakePlay(t)
			withFakePlay(t, f)
			if tc.setup != nil {
				tc.setup(f)
			}
			dir := t.TempDir()
			var stderr bytes.Buffer
			env := map[string]string{
				"APKDL_EMAIL": "user@example.com", "APKDL_TOKEN": "aas-token", "APKDL_CONFIG": freshConfig(t),
			}
			for k, v := range tc.env {
				env[k] = v
			}
			code := run(tc.args(dir), envOf(env), &stderr)
			if code != tc.wantExit {
				t.Fatalf("exit %d, want %d; stderr:\n%s", code, tc.wantExit, stderr.String())
			}
			if !strings.Contains(stderr.String(), tc.wantMsg) {
				t.Errorf("stderr lacks %q; got:\n%s", tc.wantMsg, stderr.String())
			}
			entries, _ := os.ReadDir(dir)
			if len(entries) != 0 {
				t.Errorf("failure left files behind: %v", entries)
			}
			// Anything that got as far as a download must not have published it.
			if f.downloaded && len(entries) != 0 {
				t.Errorf("a downloaded APK survived a failed run")
			}
		})
	}
}

func TestRunRefusesExistingFile(t *testing.T) {
	f := newFakePlay(t)
	withFakePlay(t, f)
	out := filepath.Join(t.TempDir(), "keep.apk")
	if err := os.WriteFile(out, []byte("mine"), 0o644); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	if code := run([]string{"-o", out, testURL}, testEnv(freshConfig(t)), &stderr); code != exitUsage {
		t.Fatalf("exit %d, want %d; stderr:\n%s", code, exitUsage, stderr.String())
	}
	got, _ := os.ReadFile(out)
	if string(got) != "mine" {
		t.Fatalf("existing output was overwritten: %q", got)
	}
	if f.downloaded {
		t.Error("refused a download but still contacted the download host")
	}
}

// freshConfig returns a token path under a per-test directory.
func freshConfig(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "cfg", "token")
}

func TestLoginStoresToken(t *testing.T) {
	f := newFakePlay(t)
	withFakePlay(t, f)
	configFile := freshConfig(t)
	dir := filepath.Dir(configFile)

	env := map[string]string{"APKDL_EMAIL": "user@example.com", "APKDL_OAUTH_TOKEN": "oauth2_4/test", "APKDL_CONFIG": configFile}
	var stderr bytes.Buffer
	if code := run([]string{"-login"}, func(k string) string { return env[k] }, &stderr); code != exitOK {
		t.Fatalf("exit %d, want 0; stderr:\n%s", code, stderr.String())
	}
	token, err := os.ReadFile(configFile)
	if err != nil {
		t.Fatalf("token not stored: %v", err)
	}
	if strings.TrimSpace(string(token)) != "aas-token" {
		t.Fatalf("stored %q, want the AAS token", token)
	}
	info, err := os.Stat(configFile)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("token mode %o, want 600", perm)
	}
	if email, _ := os.ReadFile(filepath.Join(dir, "email")); strings.TrimSpace(string(email)) != "user@example.com" {
		t.Fatalf("email not stored beside the token: %q", email)
	}

	// Without -force the stored token is not silently replaced.
	stderr.Reset()
	if code := run([]string{"-login"}, func(k string) string { return env[k] }, &stderr); code != exitError {
		t.Fatalf("second -login exit %d, want %d; stderr:\n%s", code, exitError, stderr.String())
	}
	if !strings.Contains(stderr.String(), "-force") {
		t.Errorf("refusal does not mention -force: %s", stderr.String())
	}
}

func TestLoginRejectsBadOAuthToken(t *testing.T) {
	f := newFakePlay(t)
	withFakePlay(t, f)
	tokenPath := freshConfig(t)
	env := map[string]string{"APKDL_EMAIL": "user@example.com", "APKDL_OAUTH_TOKEN": "oauth2_4/wrong", "APKDL_CONFIG": tokenPath}
	var stderr bytes.Buffer
	if code := run([]string{"-login"}, func(k string) string { return env[k] }, &stderr); code != exitError {
		t.Fatalf("exit %d, want %d; stderr:\n%s", code, exitError, stderr.String())
	}
	if !strings.Contains(stderr.String(), "single-use") {
		t.Errorf("error does not explain the one-shot token: %s", stderr.String())
	}
	if _, err := os.Stat(tokenPath); err == nil {
		t.Fatal("a rejected token was stored")
	}
}

// With no token supplied, -login must go to the browser rather than demand
// anything from the user. A browser that cannot start is a clear failure.
func TestLoginFallsBackToBrowser(t *testing.T) {
	newFakePlay(t)
	env := map[string]string{"APKDL_CONFIG": freshConfig(t), "BROWSER": "/nonexistent/chrome"}
	var stderr bytes.Buffer
	code := run([]string{"-login", "-browser", "/nonexistent/chrome", "-login-timeout", "5s"},
		envOf(env), &stderr)
	if code != exitError {
		t.Fatalf("exit %d, want %d; stderr:\n%s", code, exitError, stderr.String())
	}
	if !strings.Contains(stderr.String(), "cannot start a browser") {
		t.Errorf("browser failure not reported clearly: %s", stderr.String())
	}
}

// The pasted-token path still works for headless machines.
func TestLoginAcceptsPastedOAuthToken(t *testing.T) {
	f := newFakePlay(t)
	withFakePlay(t, f)
	configFile := freshConfig(t)
	env := map[string]string{"APKDL_OAUTH_TOKEN": "oauth2_4/test", "APKDL_CONFIG": configFile}
	var stderr bytes.Buffer
	if code := run([]string{"-login"}, envOf(env), &stderr); code != exitOK {
		t.Fatalf("exit %d, want 0; stderr:\n%s", code, stderr.String())
	}
	if raw, _ := os.ReadFile(configFile); strings.TrimSpace(string(raw)) != "aas-token" {
		t.Fatalf("stored %q", raw)
	}
	// The email came from Google's reply, not from the environment.
	if em, _ := os.ReadFile(emailPath(configFile)); strings.TrimSpace(string(em)) != "user@example.com" {
		t.Fatalf("account not taken from the auth reply: %q", em)
	}
}

func TestFindOAuthToken(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cookies []*network.Cookie
		want    string
	}{
		{"accounts.google.com", []*network.Cookie{
			{Name: "SID", Value: "x", Domain: ".google.com"},
			{Name: "oauth_token", Value: "oauth2_4/good", Domain: ".google.com"},
		}, "oauth2_4/good"},
		{"ignores other domains", []*network.Cookie{
			{Name: "oauth_token", Value: "oauth2_4/wrong", Domain: ".example.com"},
		}, ""},
		{"ignores other shapes", []*network.Cookie{
			{Name: "oauth_token", Value: "session-thing", Domain: ".google.com"},
		}, ""},
		{"nothing", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := findOAuthToken(tc.cookies); got != tc.want {
				t.Fatalf("findOAuthToken = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestStoredTokenIsUsedWithoutEnv(t *testing.T) {
	f := newFakePlay(t)
	withFakePlay(t, f)
	configFile := freshConfig(t)
	if err := storeSecret(configFile, "aas-token", false); err != nil {
		t.Fatal(err)
	}
	if err := storeSecret(emailPath(configFile), "user@example.com", false); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "a.apk")
	var stderr bytes.Buffer
	if code := run([]string{"-o", out, testURL}, envOf(map[string]string{"APKDL_CONFIG": configFile}), &stderr); code != exitOK {
		t.Fatalf("exit %d, want 0 with only stored credentials; stderr:\n%s", code, stderr.String())
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatalf("no APK written from stored credentials: %v", err)
	}
}

func TestStoreSecretForceAndMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "token")
	if err := storeSecret(path, "one", false); err != nil {
		t.Fatal(err)
	}
	if err := storeSecret(path, "two", false); err == nil {
		t.Fatal("storeSecret replaced a secret without force")
	}
	if err := storeSecret(path, "two", true); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || strings.TrimSpace(string(raw)) != "two" {
		t.Fatalf("forced store = %q, %v", raw, err)
	}
	if info, _ := os.Stat(filepath.Dir(path)); info.Mode().Perm() != 0o700 {
		t.Fatalf("config dir mode %o, want 700", info.Mode().Perm())
	}
}

// The OAuth token is single-use, so a refusal must happen before it is spent.
func TestLoginRefusesBeforeSpendingOAuthToken(t *testing.T) {
	f := newFakePlay(t)
	withFakePlay(t, f)
	configFile := freshConfig(t)
	if err := storeSecret(configFile, "old-token", false); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"APKDL_EMAIL": "user@example.com", "APKDL_OAUTH_TOKEN": "oauth2_4/test", "APKDL_CONFIG": configFile,
	}
	var stderr bytes.Buffer
	if code := run([]string{"-login"}, envOf(env), &stderr); code != exitError {
		t.Fatalf("exit %d, want %d; stderr:\n%s", code, exitError, stderr.String())
	}
	if f.exchanges != 0 {
		t.Errorf("the single-use OAuth token was spent (%d exchanges) before the -force refusal", f.exchanges)
	}
	if raw, _ := os.ReadFile(configFile); strings.TrimSpace(string(raw)) != "old-token" {
		t.Errorf("existing token changed to %q on a refused login", raw)
	}
}

// A transient Play failure after the exchange must not discard the new token.
func TestLoginKeepsTokenWhenVerificationFails(t *testing.T) {
	f := newFakePlay(t)
	f.tocFail = true
	withFakePlay(t, f)
	configFile := freshConfig(t)
	env := map[string]string{
		"APKDL_EMAIL": "user@example.com", "APKDL_OAUTH_TOKEN": "oauth2_4/test", "APKDL_CONFIG": configFile,
	}
	var stderr bytes.Buffer
	if code := run([]string{"-login"}, envOf(env), &stderr); code != exitError {
		t.Fatalf("exit %d, want %d; stderr:\n%s", code, exitError, stderr.String())
	}
	raw, err := os.ReadFile(configFile)
	if err != nil {
		t.Fatalf("the AAS token was lost when verification failed: %v", err)
	}
	if strings.TrimSpace(string(raw)) != "aas-token" {
		t.Fatalf("stored %q, want the exchanged AAS token", raw)
	}
	if !strings.Contains(stderr.String(), "token stored") {
		t.Errorf("message does not say the token was kept: %s", stderr.String())
	}
}

// Browser session cookies are the usual wrong paste; reject before any network.
func TestLoginRejectsNonOAuthToken(t *testing.T) {
	f := newFakePlay(t)
	withFakePlay(t, f)
	for _, tc := range []struct {
		value, want string
	}{
		{"SIDCC=SYNTHETIC-NOT-A-REAL-COOKIE", "SIDCC is a Google account session cookie"},
		{"__Secure-1PSIDCC=SYNTHETIC-NOT-A-REAL-COOKIE", "Google account session cookie"},
		{"_ga=SYNTHETIC; SID=SYNTHETIC-NOT-A-REAL-SESSION", "Cookie header containing SID"},
		{"ya29.a0AfH6SMA", "sign in with a browser instead"},
	} {
		env := map[string]string{
			"APKDL_EMAIL": "user@example.com", "APKDL_OAUTH_TOKEN": tc.value, "APKDL_CONFIG": freshConfig(t),
		}
		var stderr bytes.Buffer
		if code := run([]string{"-login"}, envOf(env), &stderr); code != exitUsage {
			t.Fatalf("%q: exit %d, want %d", tc.value, code, exitUsage)
		}
		if !strings.Contains(stderr.String(), tc.want) {
			t.Errorf("%q: stderr lacks %q: %s", tc.value, tc.want, stderr.String())
		}
		if strings.Contains(stderr.String(), tc.value) {
			t.Errorf("error echoed the supplied credential into stderr")
		}
	}
	if f.exchanges != 0 {
		t.Errorf("a non-OAuth value reached the auth endpoint (%d exchanges)", f.exchanges)
	}
}

// Google does not always echo the account. The token is already paid for by a
// spent OAuth token, so it must be stored regardless; only the account is missing.
func TestLoginKeepsTokenWhenReplyOmitsEmail(t *testing.T) {
	f := newFakePlay(t)
	f.noEmail = true
	withFakePlay(t, f)
	configFile := freshConfig(t)
	env := map[string]string{"APKDL_OAUTH_TOKEN": "oauth2_4/test", "APKDL_CONFIG": configFile}
	var stderr bytes.Buffer
	code := run([]string{"-login"}, envOf(env), &stderr)
	if code != exitError {
		t.Fatalf("exit %d, want %d; stderr:\n%s", code, exitError, stderr.String())
	}
	if raw, err := os.ReadFile(configFile); err != nil || strings.TrimSpace(string(raw)) != "aas-token" {
		t.Fatalf("token lost when the reply omitted the account: %q, %v", raw, err)
	}
	if !strings.Contains(stderr.String(), "did not say which account") {
		t.Errorf("message does not explain the missing account: %s", stderr.String())
	}
	if _, err := os.ReadFile(emailPath(configFile)); err == nil {
		t.Error("an empty account was written")
	}
}

// With -e supplied, an email-less reply is not an error at all.
func TestLoginWithoutReplyEmailUsesFlag(t *testing.T) {
	f := newFakePlay(t)
	f.noEmail = true
	withFakePlay(t, f)
	configFile := freshConfig(t)
	env := map[string]string{"APKDL_OAUTH_TOKEN": "oauth2_4/test", "APKDL_CONFIG": configFile}
	var stderr bytes.Buffer
	if code := run([]string{"-login", "-e", "user@example.com"}, envOf(env), &stderr); code != exitOK {
		t.Fatalf("exit %d, want 0; stderr:\n%s", code, stderr.String())
	}
	if em, _ := os.ReadFile(emailPath(configFile)); strings.TrimSpace(string(em)) != "user@example.com" {
		t.Fatalf("stored account %q", em)
	}
}

// An app-bundle delivery must be packaged, not refused: a lone base APK would
// install and crash. The result is an .apks container holding every piece.
func TestSplitDeliveryPackagesAPKS(t *testing.T) {
	f := newFakePlay(t)
	f.split = true
	withFakePlay(t, f)
	out := filepath.Join(t.TempDir(), "bundle.apks")
	var stderr bytes.Buffer
	if code := run([]string{"-o", out, testURL}, testEnv(freshConfig(t)), &stderr); code != exitOK {
		t.Fatalf("exit %d, want 0; stderr:\n%s", code, stderr.String())
	}
	zr, err := zip.OpenReader(out)
	if err != nil {
		t.Fatalf("output is not a ZIP: %v", err)
	}
	defer zr.Close()
	var names []string
	for _, file := range zr.File {
		names = append(names, file.Name)
	}
	want := []string{"base.apk", "split_config.arm64_v8a.apk", "split_config.xxhdpi.apk"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("archive holds %v, want %v (base first)", names, want)
	}
	rc, err := zr.Open("base.apk")
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	body, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(body, f.apk) {
		t.Error("base.apk inside the archive differs from what Play served")
	}
	if !strings.Contains(stderr.String(), "wrote "+out) {
		t.Errorf("no summary line: %s", stderr.String())
	}
}

// A single APK must not be written under .apks: that would be an ordinary APK
// mislabelled as an app-bundle archive.
func TestSingleAPKRefusesAPKSExtension(t *testing.T) {
	f := newFakePlay(t)
	withFakePlay(t, f)
	dir := t.TempDir()
	out := filepath.Join(dir, "single.apks")
	var stderr bytes.Buffer
	if code := run([]string{"-o", out, testURL}, testEnv(freshConfig(t)), &stderr); code != exitUsage {
		t.Fatalf("exit %d, want %d; stderr:\n%s", code, exitUsage, stderr.String())
	}
	if !strings.Contains(stderr.String(), "-o "+strings.TrimSuffix(out, ".apks")+".apk") {
		t.Errorf("message does not offer the .apk name: %s", stderr.String())
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("refused run left files: %v", entries)
	}
	if f.downloaded {
		t.Error("refused run still downloaded")
	}
}

// A split delivery must not be written under .apk.
func TestSplitDeliveryRefusesAPKExtension(t *testing.T) {
	f := newFakePlay(t)
	f.split = true
	withFakePlay(t, f)
	dir := t.TempDir()
	out := filepath.Join(dir, "bundle.apk")
	var stderr bytes.Buffer
	if code := run([]string{"-o", out, testURL}, testEnv(freshConfig(t)), &stderr); code != exitUsage {
		t.Fatalf("exit %d, want %d; stderr:\n%s", code, exitUsage, stderr.String())
	}
	if !strings.Contains(stderr.String(), "fix: name the output with .apks") {
		t.Errorf("message does not ask for .apks: %s", stderr.String())
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("refused run left files: %v", entries)
	}
}

// A zero version code must be refused, not sent to Play.
func TestZeroVersionCodeIsRefused(t *testing.T) {
	f := newFakePlay(t)
	f.noVersion = true
	withFakePlay(t, f)
	out := filepath.Join(t.TempDir(), "a.apk")
	var stderr bytes.Buffer
	if code := run([]string{"-o", out, testURL}, testEnv(freshConfig(t)), &stderr); code != exitError {
		t.Fatalf("exit %d, want %d; stderr:\n%s", code, exitError, stderr.String())
	}
	if !strings.Contains(stderr.String(), "no version to request") {
		t.Errorf("error does not name the cause: %s", stderr.String())
	}
	if f.purchases != 0 {
		t.Errorf("acquired %d times with no version", f.purchases)
	}
}
