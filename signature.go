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
	"sort"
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
// --print-certs --verbose`.
//
// Signers appear as "V2 Signer: certificate DN: …" or, with more than one,
// "V2 Signer #1: certificate DN: …"; Google's Source Stamp signer is not the
// publisher's certificate and is ignored.
func parseApksignerOutput(out string) (*signatureReport, error) {
	report := &signatureReport{}
	byLabel := map[string]*apkSigner{}

	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "Source Stamp Signer") {
			continue
		}
		label, rest, ok := splitSignerLine(line)
		if !ok {
			continue
		}
		signer := byLabel[label]
		if signer == nil {
			signer = &apkSigner{}
			byLabel[label] = signer
			report.signers = append(report.signers, *signer)
		}
		switch {
		case strings.HasPrefix(rest, "certificate DN:"):
			signer.Subject = strings.TrimSpace(strings.TrimPrefix(rest, "certificate DN:"))
		case strings.HasPrefix(rest, "certificate SHA-256 digest:"):
			signer.SHA256 = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(rest, "certificate SHA-256 digest:")))
		case strings.HasPrefix(rest, "key algorithm:"):
			signer.KeyAlg = strings.TrimSpace(strings.TrimPrefix(rest, "key algorithm:"))
		}
		report.signers = report.signers[:0]
		for _, key := range sortedKeys(byLabel) {
			report.signers = append(report.signers, *byLabel[key])
		}
	}

	// A signer that lacks either identity field proves nothing about who signed.
	verified := report.signers[:0]
	for _, s := range report.signers {
		if s.SHA256 == "" || s.Subject == "" {
			return nil, fmt.Errorf("apksigner described a signer without a certificate (%q / %q)", s.Subject, s.SHA256)
		}
		verified = append(verified, s)
	}
	report.signers = verified
	if len(report.signers) == 0 {
		return nil, errors.New("apksigner reported no signer certificates")
	}
	return report, nil
}

// sortedKeys makes the signer order stable for tests and messages.
func sortedKeys(m map[string]*apkSigner) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// splitSignerLine recognises "<scheme> Signer[ #n]: <field>[: value]" and returns
// the signer's label and the remaining field text.
func splitSignerLine(line string) (label, rest string, ok bool) {
	i := strings.Index(line, "Signer")
	if i <= 0 {
		return "", "", false
	}
	tail := line[i+len("Signer"):]
	if strings.HasPrefix(tail, " #") {
		// "Signer #2: …"
		if j := strings.Index(tail, ": "); j >= 0 {
			label = line[:i] + tail[:j]
			return label, tail[j+2:], true
		}
	}
	if strings.HasPrefix(tail, ": ") {
		return line[:i] + "Signer", tail[2:], true
	}
	return "", "", false
}

// signerSetKey is the identity of a signer set: every certificate digest, sorted,
// so two APKs signed by the same set compare equal regardless of order.
func signerSetKey(report *signatureReport) string {
	digests := make([]string, 0, len(report.signers))
	for _, s := range report.signers {
		digests = append(digests, strings.ToLower(s.SHA256))
	}
	sort.Strings(digests)
	return strings.Join(digests, ",")
}

// checkSignature verifies one downloaded APK and compares its signer with the
// publisher certificate Play reported for the app.
func checkSignature(ctx context.Context, path string, files []remoteFile, info *appInfo, baseSet *string, stderr io.Writer) error {
	report, err := verifyAPK(ctx, path)
	if err != nil {
		return err
	}
	label := path
	if len(files) == 1 && files[0].name != "" {
		label = files[0].name
	}

	// Every file of one app must be signed by the same key set: a bundle that
	// mixes signers does not install as one app.
	set := signerSetKey(report)
	if *baseSet == "" {
		*baseSet = set
	} else if *baseSet != set {
		return fmt.Errorf("%s is signed by a different key set than the rest of the app; refusing a mixed-signer bundle", label)
	}

	names := make([]string, 0, len(report.signers))
	for _, s := range report.signers {
		names = append(names, s.Subject)
	}
	subjects := strings.Join(names, "; ")

	if len(info.CertDigests) > 0 {
		// Every signer must be one Play named; a set containing a stranger is not
		// the publisher's app, even if one member happens to match.
		for _, s := range report.signers {
			matched := false
			for _, want := range info.CertDigests {
				if strings.EqualFold(s.SHA256, want) {
					matched = true
				}
			}
			if !matched {
				return fmt.Errorf("%s: signer %s is not a publisher certificate Play reported for %s; refusing to keep it",
					label, s.Subject, info.Package)
			}
		}
		fmt.Fprintf(stderr, "apk-dl: %s signature OK, signer matches Play: %s\n", label, subjects)
		return nil
	}
	fmt.Fprintf(stderr, "apk-dl: %s signature OK (Play sent no publisher certificate to compare): %s\n", label, subjects)
	return nil
}
