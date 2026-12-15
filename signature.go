package main

// APK signature verification, by the official Android tool.
//
// Google's hashes prove the bytes match what Play sent, but say nothing about
// who signed them. apk-dl does not reimplement the signature schemes: it asks
// apksigner, the Android SDK's own verifier, and fails closed if that tool is
// missing or produces no verdict. Reimplementing v2/v3 is a good way to accept a
// file Android would reject.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// errNoVerifier means apksigner could not be found.
var errNoVerifier = errors.New("apksigner not found")

// signatureReport is what apksigner proved about one APK.
type signatureReport struct {
	signers []apkSigner
}

// apkSigner is one signer apksigner reported.
type apkSigner struct {
	Subject string
	SHA256  string
	KeyAlg  string
	Schemes []string
}

// apksignerBin resolves the verifier: $APKDL_APKSIGNER, then PATH, then a few
// common SDK locations.
func apksignerBin() (string, error) {
	if p := os.Getenv("APKDL_APKSIGNER"); p != "" {
		return p, nil
	}
	if p, err := exec.LookPath("apksigner"); err == nil {
		return p, nil
	}
	candidates := []string{
		filepath.Join(os.Getenv("ANDROID_HOME"), "build-tools"),
		filepath.Join(os.Getenv("ANDROID_SDK_ROOT"), "build-tools"),
		filepath.Join(os.Getenv("HOME"), "Android", "Sdk", "build-tools"),
	}
	for _, dir := range candidates {
		if dir == "" || dir == "build-tools" {
			continue
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		// Newest build-tools first: version names sort lexically well enough.
		for i := len(entries) - 1; i >= 0; i-- {
			if !entries[i].IsDir() {
				continue
			}
			p := filepath.Join(dir, entries[i].Name(), "apksigner")
			if info, err := os.Stat(p); err == nil && info.Mode()&0o111 != 0 {
				return p, nil
			}
		}
	}
	return "", fmt.Errorf("%w: install the Android SDK build-tools, or set APKDL_APKSIGNER to the binary", errNoVerifier)
}

// verifyAPK asks apksigner to verify one APK and returns what it proved.
// Anything other than a clean exit with signer details is a failure.
func verifyAPK(ctx context.Context, path string) (*signatureReport, error) {
	bin, err := apksignerBin()
	if err != nil {
		return nil, err
	}
	runCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	cmd := exec.CommandContext(runCtx, bin, "verify", "--print-certs", "--verbose", path)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()

	out := stdout.String() + stderr.String()
	if runErr != nil {
		return nil, fmt.Errorf("%s is not correctly signed: %s", path, verifierReason(out, runErr))
	}
	report, err := parseApksignerOutput(out)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return report, nil
}

// verifierReason pulls the useful line out of apksigner's output.
func verifierReason(out string, runErr error) string {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "ERROR: "))
		line = strings.TrimSpace(strings.TrimPrefix(line, "DOES NOT VERIFY"))
		if line == "" || strings.HasPrefix(line, "WARNING") {
			continue
		}
		return line
	}
	if errors.Is(runErr, context.DeadlineExceeded) {
		return "apksigner timed out"
	}
	return runErr.Error()
}

// parseApksignerOutput reads the signer blocks of `apksigner verify
// --print-certs --verbose`, ignoring the Source Stamp signer, which is Google's
// own stamp rather than the app publisher.
func parseApksignerOutput(out string) (*signatureReport, error) {
	report := &signatureReport{}
	byPrefix := map[string]*apkSigner{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "Verified using v"):
			// "Verified using v3 scheme (APK Signature Scheme v3): true"
			fields := strings.Fields(line)
			if len(fields) < 5 || !strings.HasSuffix(line, ": true") {
				continue
			}
			scheme := strings.TrimPrefix(fields[2], "v")
			if signer := lastSigner(byPrefix); signer != nil {
				signer.Schemes = append(signer.Schemes, scheme)
			}
		case strings.Contains(line, "Source Stamp Signer:"):
			// Google's stamp, not the publisher's certificate.
		case strings.HasSuffix(line, "Signer: certificate DN:") || strings.Contains(line, "Signer: certificate DN:"):
			prefix := strings.SplitN(line, " Signer:", 2)[0]
			subject := strings.TrimSpace(strings.SplitN(line, "certificate DN:", 2)[1])
			byPrefix[prefix] = &apkSigner{Subject: subject}
			report.signers = append(report.signers, *byPrefix[prefix])
		case strings.Contains(line, "Signer: certificate SHA-256 digest:"):
			prefix := strings.SplitN(line, " Signer:", 2)[0]
			digest := strings.TrimSpace(strings.SplitN(line, "digest:", 2)[1])
			if signer := byPrefix[prefix]; signer != nil {
				signer.SHA256 = strings.ToLower(digest)
				replaceSigner(report, signer)
			}
		case strings.Contains(line, "Signer: key algorithm:"):
			prefix := strings.SplitN(line, " Signer:", 2)[0]
			alg := strings.TrimSpace(strings.SplitN(line, "algorithm:", 2)[1])
			if signer := byPrefix[prefix]; signer != nil {
				signer.KeyAlg = alg
				replaceSigner(report, signer)
			}
		}
	}
	if len(report.signers) == 0 {
		return nil, errors.New("apksigner reported no signer certificates")
	}
	for _, s := range report.signers {
		if s.SHA256 == "" {
			return nil, fmt.Errorf("apksigner reported signer %q without a certificate digest", s.Subject)
		}
	}
	return report, nil
}

func lastSigner(byPrefix map[string]*apkSigner) *apkSigner {
	var last *apkSigner
	for _, s := range byPrefix {
		last = s
	}
	return last
}

// replaceSigner keeps the report's copy in step with the map's.
func replaceSigner(report *signatureReport, updated *apkSigner) {
	for i := range report.signers {
		if report.signers[i].Subject == updated.Subject {
			report.signers[i] = *updated
			return
		}
	}
}

// checkSignature verifies one downloaded APK and compares its signer with the
// publisher certificate Play reported for the app. Both must agree, or the file
// is not the app the store promised.
func checkSignature(ctx context.Context, path string, files []remoteFile, info *appInfo, stderr io.Writer) error {
	report, err := verifyAPK(ctx, path)
	if err != nil {
		return err
	}
	label := path
	if len(files) == 1 && files[0].name != "" {
		label = files[0].name
	}
	names := make([]string, 0, len(report.signers))
	for _, s := range report.signers {
		names = append(names, s.Subject)
	}
	if len(info.CertDigests) > 0 {
		matched := false
		for _, s := range report.signers {
			for _, want := range info.CertDigests {
				if strings.EqualFold(s.SHA256, want) {
					matched = true
				}
			}
		}
		if !matched {
			return fmt.Errorf("%s: signer does not match the publisher Play reports for %s; refusing to keep it (apksigner: %s)",
				label, info.Package, strings.Join(names, "; "))
		}
		fmt.Fprintf(stderr, "apk-dl: %s signature OK, signer matches Play: %s\n", label, strings.Join(names, "; "))
		return nil
	}
	// No publisher hashes to compare against: the signature is still proven, and
	// the signer is reported so it can be checked by hand.
	fmt.Fprintf(stderr, "apk-dl: %s signature OK (Play sent no publisher certificate to compare): %s\n", label, strings.Join(names, "; "))
	return nil
}
