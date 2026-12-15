package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/peskycipher/apk-dl/internal/gplay"
	"google.golang.org/protobuf/proto"
)

const testURL = "https://play.google.com/store/apps/details?id=com.x8bit.bitwarden&pli=1"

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
	mu         sync.Mutex
	downloaded bool
	purchased  bool
	gotCookie  string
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
					VersionCode:      proto.Int32(20241234),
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
	oldCheckin, oldAuth, oldBase := checkinURL, authURL, fdfeBaseURL
	checkinURL = f.URL + "/checkin"
	authURL = f.URL + "/auth"
	fdfeBaseURL = f.URL + "/fdfe/"
	t.Cleanup(func() { checkinURL, authURL, fdfeBaseURL = oldCheckin, oldAuth, oldBase })
}

func testEnv(k string) string {
	return map[string]string{"APKDL_EMAIL": "user@example.com", "APKDL_TOKEN": "aas-token"}[k]
}

func TestRunDownloadsAPK(t *testing.T) {
	f := newFakePlay(t)
	withFakePlay(t, f)

	out := filepath.Join(t.TempDir(), "com.bitwarden.vault.apk")
	var stderr bytes.Buffer
	code := run([]string{"-o", out, testURL}, testEnv, &stderr)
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
		name     string
		args     func(dir string) []string
		setup    func(*fakePlay)
		env      func(string) string
		wantExit int
		wantMsg  string
	}{
		{
			name:     "bad credentials",
			args:     func(dir string) []string { return []string{"-o", filepath.Join(dir, "a.apk"), testURL} },
			setup:    func(f *fakePlay) { f.badToken = true },
			env:      testEnv,
			wantExit: exitError,
			wantMsg:  "Google rejected the Play credentials",
		},
		{
			name:     "split-only delivery",
			args:     func(dir string) []string { return []string{"-o", filepath.Join(dir, "a.apk"), testURL} },
			setup:    func(f *fakePlay) { f.split = true },
			env:      testEnv,
			wantExit: exitError,
			wantMsg:  "delivered as a split set (config.arm64_v8a, config.xxhdpi)",
		},
		{
			name:     "paid app",
			args:     func(dir string) []string { return []string{"-o", filepath.Join(dir, "a.apk"), testURL} },
			setup:    func(f *fakePlay) { f.paid = true },
			env:      testEnv,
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
			env:      testEnv,
			wantExit: exitError,
			wantMsg:  "checksum mismatch",
		},
		{
			name:     "missing credentials",
			args:     func(dir string) []string { return []string{"-o", filepath.Join(dir, "a.apk"), testURL} },
			env:      func(string) string { return "" },
			wantExit: exitUsage,
			wantMsg:  "APKDL_TOKEN",
		},
		{
			name: "malformed url",
			args: func(dir string) []string {
				return []string{"-o", filepath.Join(dir, "a.apk"), "https://example.com/store/apps/details?id=com.a.b"}
			},
			env:      testEnv,
			wantExit: exitUsage,
			wantMsg:  "host must be play.google.com",
		},
		{
			name:     "not an apk name",
			args:     func(dir string) []string { return []string{"-o", filepath.Join(dir, "a.zip"), testURL} },
			env:      testEnv,
			wantExit: exitUsage,
			wantMsg:  "must end in .apk",
		},
		{
			name:     "missing output flag",
			args:     func(dir string) []string { return []string{testURL} },
			env:      testEnv,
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
			code := run(tc.args(dir), tc.env, &stderr)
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
	if code := run([]string{"-o", out, testURL}, testEnv, &stderr); code != exitUsage {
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
