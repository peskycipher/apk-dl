package main

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// stubApksigner installs a fake verifier that prints the given output and
// exits with the given code, and points apk-dl at it.
func stubApksigner(t *testing.T, exitCode int, output string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "apksigner")
	script := "#!/bin/sh\ncat <<'EOT'\n" + output + "\nEOT\nexit " + strconv.Itoa(exitCode) + "\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APKDL_APKSIGNER", path)
}

const goodSignerOutput = `Verified using v2 scheme (APK Signature Scheme v2): false
Verified using v3 scheme (APK Signature Scheme v3): true
Number of signers: 1
V3.0 Signer: certificate DN: CN=Test, O=Example
V3.0 Signer: certificate SHA-256 digest: 377ee5704d74435ea09d95febdb1ae55e75d21205781feb6802f94ed3e4bb325
V3.0 Signer: key algorithm: RSA
Source Stamp Signer: certificate DN: CN=Android
Source Stamp Signer: certificate SHA-256 digest: aaaa`

func TestParseApksignerOutputIgnoresSourceStamp(t *testing.T) {
	report, err := parseApksignerOutput(goodSignerOutput)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.signers) != 1 {
		t.Fatalf("got %d signers, want 1 (the Source Stamp signer is not the publisher)", len(report.signers))
	}
	s := report.signers[0]
	if s.Subject != "CN=Test, O=Example" || s.KeyAlg != "RSA" {
		t.Errorf("signer = %+v", s)
	}
	if s.SHA256 != "377ee5704d74435ea09d95febdb1ae55e75d21205781feb6802f94ed3e4bb325" {
		t.Errorf("digest = %q", s.SHA256)
	}
}

func TestVerifyAPKRejectsTampered(t *testing.T) {
	stubApksigner(t, 1, "DOES NOT VERIFY\nERROR: APK Signature Scheme v3 signer #1: APK integrity check failed")
	if _, err := verifyAPK(context.Background(), "x.apk"); err == nil {
		t.Fatal("a failing apksigner was treated as success")
	} else if !strings.Contains(err.Error(), "integrity check failed") {
		t.Errorf("error does not carry the reason: %v", err)
	}
}

// Fail closed: no verifier means no verification, never a silent pass.
func TestVerifyAPKFailsClosedWithoutVerifier(t *testing.T) {
	t.Setenv("APKDL_APKSIGNER", "/nonexistent/apksigner")
	t.Setenv("PATH", "/nonexistent")
	if _, err := verifyAPK(context.Background(), "x.apk"); err == nil {
		t.Fatal("verification passed with no apksigner")
	}
}

// A verifier that reports no signer proves nothing.
func TestVerifyAPKRejectsNoSignerOutput(t *testing.T) {
	stubApksigner(t, 0, "Verified using v3 scheme (APK Signature Scheme v3): true")
	if _, err := verifyAPK(context.Background(), "x.apk"); err == nil {
		t.Fatal("an empty signer list was accepted")
	}
}

// The signer must match the publisher certificate Play reported.
func TestCheckSignatureComparesPublisher(t *testing.T) {
	stubApksigner(t, 0, goodSignerOutput)
	ctx := context.Background()

	info := &appInfo{
		Package:     "com.example",
		CertDigests: []string{"377EE5704d74435ea09d95febdb1ae55e75d21205781feb6802f94ed3e4bb325"},
	}
	var log strings.Builder
	var baseSet string
	if err := checkSignature(ctx, "base.apk", []remoteFile{{name: "base.apk"}}, info, &baseSet, &log); err != nil {
		t.Fatalf("matching publisher refused: %v", err)
	}
	if !strings.Contains(log.String(), "matches Play") {
		t.Errorf("no confirmation logged: %s", log.String())
	}

	info.CertDigests = []string{"00" + strings.Repeat("00", 31)}
	if err := checkSignature(ctx, "base.apk", []remoteFile{{name: "base.apk"}}, info, &baseSet, &log); err == nil {
		t.Fatal("a signer unrelated to the publisher was accepted")
	} else if !strings.Contains(err.Error(), "is not a publisher certificate Play reported") {
		t.Errorf("unhelpful error: %v", err)
	}
}

// apksigner numbers signers when there are several; both spellings must parse.
func TestParseApksignerNumberedSigners(t *testing.T) {
	out := `Number of signers: 2
V2 Signer #1: certificate DN: CN=Test
V2 Signer #1: certificate SHA-256 digest: 377ee5704d74435ea09d95febdb1ae55e75d21205781feb6802f94ed3e4bb325
V2 Signer #1: key algorithm: RSA
V2 Signer #2: certificate DN: CN=Test2, O=Second
V2 Signer #2: certificate SHA-256 digest: 848a15db9b2b3b3f252d0188ef8b478d60b9c05fa57895d9b42f506daf91f0aa
V2 Signer #2: key algorithm: RSA`
	report, err := parseApksignerOutput(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.signers) != 2 {
		t.Fatalf("got %d signers, want 2", len(report.signers))
	}
	if report.signers[0].Subject != "CN=Test" || report.signers[1].Subject != "CN=Test2, O=Second" {
		t.Errorf("subjects = %q, %q", report.signers[0].Subject, report.signers[1].Subject)
	}
}

// Legacy v1/v2-only APKs print "V1 Signer:" / "V2 Signer:" without a number.
func TestParseApksignerLegacySchemes(t *testing.T) {
	for _, line := range []string{"V1 Signer", "V2 Signer"} {
		out := line + `: certificate DN: CN=Test
` + line + `: certificate SHA-256 digest: 377ee5704d74435ea09d95febdb1ae55e75d21205781feb6802f94ed3e4bb325`
		report, err := parseApksignerOutput(out)
		if err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		if len(report.signers) != 1 || report.signers[0].Subject != "CN=Test" {
			t.Errorf("%s parsed wrong: %+v", line, report.signers)
		}
	}
}

// A bundle whose splits are signed by different keys must be refused.
func TestCheckSignatureRejectsMixedSigners(t *testing.T) {
	stubApksigner(t, 0, goodSignerOutput)
	ctx := context.Background()
	info := &appInfo{Package: "com.example"}
	var log strings.Builder
	var baseSet string
	files := []remoteFile{{name: "base.apk"}}
	if err := checkSignature(ctx, "base.apk", files, info, &baseSet, &log); err != nil {
		t.Fatal(err)
	}
	// Same set again: fine.
	if err := checkSignature(ctx, "split.apk", files, info, &baseSet, &log); err != nil {
		t.Fatalf("identical signer set refused: %v", err)
	}
	// A different signer: refused before anything is written.
	stubApksigner(t, 0, "V2 Signer: certificate DN: CN=Other\nV2 Signer: certificate SHA-256 digest: aaaa")
	if err := checkSignature(ctx, "split.apk", files, info, &baseSet, &log); err == nil {
		t.Fatal("a split signed by another key was accepted")
	} else if !strings.Contains(err.Error(), "different key set") {
		t.Errorf("unhelpful error: %v", err)
	}
}
