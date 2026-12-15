package main

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func apkBytes() []byte { return []byte("PK\x03\x04" + strings.Repeat("payload", 512)) }

// fileServer serves body with the given status, and can cut the connection
// after limit bytes to simulate an interrupted transfer.
func fileServer(t *testing.T, body []byte, limit int64) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if limit > 0 {
			w.Header().Set("Content-Length", fmt.Sprint(len(body)))
			w.Write(body[:limit])
			w.(http.Flusher).Flush()
			if hijacker, ok := w.(http.Hijacker); ok {
				conn, _, err := hijacker.Hijack()
				if err == nil {
					conn.Close()
				}
			}
			return
		}
		w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestSaveAPKVerifiesAndPublishes(t *testing.T) {
	body := apkBytes()
	sum := sha256.Sum256(body)
	s1 := sha1.Sum(body)
	srv := fileServer(t, body, 0)
	dst := filepath.Join(t.TempDir(), "out.apk")
	var progress bytes.Buffer

	n, err := saveAPK(context.Background(), dst, &delivery{
		packageName: "com.example",
		base: remoteFile{
			size: int64(len(body)), sha256: sum[:], sha1: s1[:], url: srv.URL,
		},
	}, srv.Client(), &progress, nil)
	if err != nil {
		t.Fatalf("saveAPK: %v", err)
	}
	if n != int64(len(body)) {
		t.Fatalf("wrote %d bytes, want %d", n, len(body))
	}
	got, err := os.ReadFile(dst)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("published file wrong: %v", err)
	}
	if !strings.Contains(progress.String(), "100%") {
		t.Errorf("progress never reached 100%%: %q", progress.String())
	}
	if extras, _ := filepath.Glob(filepath.Join(filepath.Dir(dst), ".*part*")); len(extras) != 0 {
		t.Errorf("temp files left behind: %v", extras)
	}
}

func TestSaveAPKFailureCases(t *testing.T) {
	body := apkBytes()
	good := sha256.Sum256(body)
	for _, tc := range []struct {
		name    string
		limit   int64
		base    remoteFile
		status  int
		wantMsg string
	}{
		{
			name:    "checksum mismatch",
			base:    remoteFile{size: int64(len(body)), sha256: bytes.Repeat([]byte{0xab}, 32)},
			wantMsg: "checksum mismatch",
		},
		{
			name:    "short body",
			limit:   int64(len(body)) / 2,
			base:    remoteFile{size: int64(len(body)), sha256: good[:]},
			wantMsg: "interrupted",
		},
		{
			name:    "size mismatch",
			base:    remoteFile{size: int64(len(body)) + 10, sha256: good[:]},
			wantMsg: "incomplete",
		},
		{
			name:    "not a zip",
			base:    remoteFile{sha256: sha256Of([]byte("<html>no</html>"))},
			wantMsg: "not an APK",
		},
		{
			name:    "server error",
			status:  http.StatusForbidden,
			base:    remoteFile{},
			wantMsg: "HTTP 403",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			serveBody := body
			if tc.name == "not a zip" {
				serveBody = []byte("<html>no</html>")
			}
			srv := fileServer(t, serveBody, tc.limit)
			if tc.status != 0 {
				srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					http.Error(w, "denied", tc.status)
				}))
				t.Cleanup(srv.Close)
			}
			tc.base.url = srv.URL
			dir := t.TempDir()
			dst := filepath.Join(dir, "out.apk")
			_, err := saveAPK(context.Background(), dst, &delivery{packageName: "p", base: tc.base}, srv.Client(), &bytes.Buffer{}, nil)
			if err == nil || !strings.Contains(err.Error(), tc.wantMsg) {
				t.Fatalf("saveAPK error = %v, want one mentioning %q", err, tc.wantMsg)
			}
			if _, statErr := os.Stat(dst); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("failure left an output file at %s", dst)
			}
			if leftovers, _ := filepath.Glob(filepath.Join(dir, ".*part*")); len(leftovers) != 0 {
				t.Fatalf("failure left temp files: %v", leftovers)
			}
		})
	}
}

func TestSaveAPKHonoursCancel(t *testing.T) {
	body := apkBytes()
	srv := fileServer(t, body, 0)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dst := filepath.Join(t.TempDir(), "out.apk")
	_, err := saveAPK(ctx, dst, &delivery{base: remoteFile{size: int64(len(body)), url: srv.URL}}, srv.Client(), &bytes.Buffer{}, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("saveAPK error = %v, want context.Canceled", err)
	}
	if _, statErr := os.Stat(dst); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("cancelled save published %s", dst)
	}
}

func TestSaveAPKDoesNotOverwrite(t *testing.T) {
	body := apkBytes()
	sum := sha256.Sum256(body)
	srv := fileServer(t, body, 0)
	dst := filepath.Join(t.TempDir(), "out.apk")
	if err := os.WriteFile(dst, []byte("mine"), 0o644); err != nil {
		t.Fatal(err)
	}
	// saveAPK's caller validates first, but publishing must not clobber a file
	// created by someone else mid-download either.
	_, err := saveAPK(context.Background(), dst, &delivery{base: remoteFile{size: int64(len(body)), sha256: sum[:], url: srv.URL}}, srv.Client(), &bytes.Buffer{}, nil)
	if err == nil {
		t.Fatal("saveAPK overwrote an existing file")
	}
	got, _ := os.ReadFile(dst)
	if string(got) != "mine" {
		t.Fatalf("existing file replaced: %q", got)
	}
}

func sha256Of(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

func TestNormalizeHash(t *testing.T) {
	raw := []byte("0123456789abcdefghij")
	b20 := make([]byte, 20)
	for i := range b20 {
		b20[i] = byte(i + 1)
	}
	for _, tc := range []struct {
		in   string
		want []byte
	}{
		{hexOf(raw), raw},
		{"AQIDBAUGBwgJCgsMDQ4PEBESExQ=", b20}, // the same 20 bytes, base64
		{"", nil},
		{"not a hash", nil},
	} {
		got := normalizeHash(tc.in, 20)
		if tc.want != nil && !bytes.Equal(got, tc.want) {
			t.Errorf("normalizeHash(%q) = %x, want %x", tc.in, got, tc.want)
		}
		if tc.want == nil && got != nil {
			t.Errorf("normalizeHash(%q) = %x, want nil", tc.in, got)
		}
	}
	// Play also returns SHA-256 as 32 base64 bytes.
	b32 := make([]byte, 32)
	for i := range b32 {
		b32[i] = byte(i)
	}
	if got := normalizeHash(base64StdOf(b32), 32); !bytes.Equal(got, b32) {
		t.Errorf("base64 SHA-256 not decoded: %x", got)
	}
}

func hexOf(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&0xf])
	}
	return string(out)
}

func base64StdOf(b []byte) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	var out strings.Builder
	for i := 0; i < len(b); i += 3 {
		var chunk [3]byte
		n := copy(chunk[:], b[i:])
		v := uint32(chunk[0])<<16 | uint32(chunk[1])<<8 | uint32(chunk[2])
		out.WriteByte(alphabet[v>>18&0x3f])
		out.WriteByte(alphabet[v>>12&0x3f])
		if n > 1 {
			out.WriteByte(alphabet[v>>6&0x3f])
		} else {
			out.WriteByte('=')
		}
		if n > 2 {
			out.WriteByte(alphabet[v&0x3f])
		} else {
			out.WriteByte('=')
		}
	}
	return out.String()
}
