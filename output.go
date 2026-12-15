package main

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// saveAPK streams the delivery's one APK beside its destination, verifies it
// against the hashes Google returned, and only then publishes it. On any
// failure the partial file is removed and the destination is untouched.
func saveAPK(ctx context.Context, dst string, dl *delivery, hc *http.Client, progress io.Writer) (int64, error) {
	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(dst)+".part-*")
	if err != nil {
		return 0, fmt.Errorf("cannot create a temporary file in %q: %w", dir, err)
	}
	tmpName := tmp.Name()
	published := false
	defer func() {
		if !published {
			tmp.Close()
			os.Remove(tmpName)
		}
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dl.base.url, nil)
	if err != nil {
		return 0, err
	}
	ua := dl.userAgent
	if ua == "" {
		ua = defaultDevice(35).userAgent()
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept-Encoding", "identity")
	for _, ck := range dl.cookies {
		req.AddCookie(ck)
	}
	res, err := hc.Do(req)
	if err != nil {
		return 0, fmt.Errorf("download: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
		return 0, fmt.Errorf("download: HTTP %d: %s", res.StatusCode, truncate(string(body), 200))
	}
	if res.ContentLength > 0 && dl.base.size > 0 && res.ContentLength != dl.base.size {
		return 0, fmt.Errorf("download: Play offered %d bytes but advertised %d; retry", res.ContentLength, dl.base.size)
	}

	s1, s256 := sha1.New(), sha256.New()
	total := orZero(res.ContentLength)
	if total == 0 {
		total = dl.base.size
	}
	bar := newProgress(progress, total)
	n, err := io.Copy(io.MultiWriter(tmp, s1, s256), io.TeeReader(res.Body, bar))
	if err != nil {
		return 0, fmt.Errorf("download interrupted after %s: %w", humanBytes(n), err)
	}
	if dl.base.size > 0 && n != dl.base.size {
		return 0, fmt.Errorf("download incomplete: got %d of %d bytes", n, dl.base.size)
	}
	bar.done()

	if err := verify(tmp, s1, s256, dl.base); err != nil {
		return 0, err
	}
	if err := tmp.Sync(); err != nil {
		return 0, fmt.Errorf("cannot flush %q: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return 0, fmt.Errorf("cannot close %q: %w", tmpName, err)
	}
	if err := publish(tmpName, dst); err != nil {
		return 0, err
	}
	published = true
	return n, nil
}

// verify checks the APK against Play's hashes when it supplied them, and
// always checks it is a ZIP: the APK format's one unskippable invariant.
func verify(f *os.File, s1, s256 hash.Hash, base remoteFile) error {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("cannot rewind downloaded file: %w", err)
	}
	magic := make([]byte, 4)
	if _, err := io.ReadFull(f, magic); err != nil || string(magic) != "PK\x03\x04" {
		return fmt.Errorf("downloaded file is not an APK (no ZIP header); Play may have served an error page")
	}
	if base.sha256 != nil && !equalBytes(s256.Sum(nil), base.sha256) {
		return errors.New("checksum mismatch: SHA-256 of the download does not match Google's; file discarded")
	}
	if base.sha1 != nil && !equalBytes(s1.Sum(nil), base.sha1) {
		return errors.New("checksum mismatch: SHA-1 of the download does not match Google's; file discarded")
	}
	return nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

// publish moves the verified temp file into place without ever clobbering an
// existing file. A hard link gives atomic no-overwrite semantics; on
// filesystems without links, rename is the only option.
func publish(tmpName, dst string) error {
	err := os.Link(tmpName, dst)
	if err == nil {
		return os.Remove(tmpName)
	}
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%q was created while downloading; refusing to overwrite it", dst)
	}
	// Some filesystems (FAT, some container layers) refuse links outright;
	// cross-device temp/destination pairs cannot be linked either. Only then
	// does rename remain as a racier fallback.
	if !errors.Is(err, syscall.EPERM) && !errors.Is(err, syscall.ENOTSUP) && !errors.Is(err, syscall.EXDEV) {
		return fmt.Errorf("cannot move the APK into place: %w", err)
	}
	return os.Rename(tmpName, dst)
}

// progress reports bytes on stderr: a single updating line on a terminal,
// whole-percent lines otherwise so logs stay readable.
type progress struct {
	w       io.Writer
	total   int64
	written int64
	start   time.Time
	last    time.Time
	lastPct int
	term    bool
	stopped bool
}

func newProgress(w io.Writer, total int64) *progress {
	p := &progress{w: w, total: total, start: time.Now(), lastPct: -1}
	if f, ok := w.(*os.File); ok {
		if st, err := f.Stat(); err == nil && st.Mode()&os.ModeCharDevice != 0 {
			p.term = true
		}
	}
	return p
}

func (p *progress) Write(b []byte) (int, error) {
	p.written += int64(len(b))
	p.render(false)
	return len(b), nil
}

func (p *progress) done() { p.render(true) }

func (p *progress) render(final bool) {
	if p.total <= 0 && !final {
		return
	}
	pct := 100
	if p.total > 0 {
		pct = int(p.written * 100 / p.total)
	}
	if !p.term {
		if pct < p.lastPct+10 && !final {
			return
		}
		if pct == p.lastPct && !final {
			return
		}
		p.lastPct = pct
		fmt.Fprintf(p.w, "apk-dl: %3d%% %s\n", pct, rateLine(p.written, p.start))
		return
	}
	if !final && time.Since(p.last) < 100*time.Millisecond {
		return
	}
	p.last = time.Now()
	if p.total > 0 {
		fmt.Fprintf(p.w, "\r\033[2Kapk-dl: %3d%% %s / %s  %s", pct, humanBytes(p.written), humanBytes(p.total), rateLine(p.written, p.start))
	} else {
		fmt.Fprintf(p.w, "\r\033[2Kapk-dl: %s  %s", humanBytes(p.written), rateLine(p.written, p.start))
	}
	if final {
		fmt.Fprint(p.w, "\n")
	}
}

func rateLine(written int64, start time.Time) string {
	secs := time.Since(start).Seconds()
	if secs <= 0 {
		return ""
	}
	return fmt.Sprintf("%s/s", humanBytes(int64(float64(written)/secs)))
}

func orZero(n int64) int64 {
	if n < 0 {
		return 0
	}
	return n
}
