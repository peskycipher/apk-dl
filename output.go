package main

import (
	"archive/zip"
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

// saveAPK downloads every file the install needs, verifies each against the
// hashes Google returned, and publishes them.
//
// A single-APK app is written straight to dst. An app-bundle delivery (base plus
// splits) is written as a ZIP container of those exact files, named dst, which is
// the .apks format bundletool, SAI and APKEditor understand; apk-dl does not merge
// or re-sign anything.
func saveAPK(ctx context.Context, dst string, dl *delivery, hc *http.Client, progress io.Writer, verify func(path string, files []remoteFile) error) (int64, error) {
	files := dl.files()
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

	var total int64
	if len(files) > 1 {
		// Collect the split files in a scratch directory, then write the archive.
		staged, written, err := collect(ctx, dl, files, hc, progress)
		if err != nil {
			return 0, err
		}
		defer os.RemoveAll(staged)
		if verify != nil {
			// Each APK is checked before it is packed, so what goes into the
			// archive is exactly what was verified.
			for _, file := range files {
				if err := verify(filepath.Join(staged, file.name), []remoteFile{file}); err != nil {
					return 0, err
				}
			}
		}
		total, err = writeAPKS(tmp, staged, files)
		if err != nil {
			return 0, err
		}
		if written == 0 {
			return 0, errors.New("download: Play delivered no content")
		}
	} else {
		n, err := download(ctx, tmp, files[0], dl, hc, progress)
		if err != nil {
			return 0, err
		}
		if verify != nil {
			if err := verify(tmpName, files); err != nil {
				return 0, err
			}
		}
		total = n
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
	return total, nil
}

// download streams one artifact into f, hashing and verifying it as it goes.
func download(ctx context.Context, f *os.File, file remoteFile, dl *delivery, hc *http.Client, progress io.Writer) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, file.url, nil)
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
		return 0, fmt.Errorf("download %s: %w", file.name, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
		return 0, fmt.Errorf("download %s: HTTP %d: %s", file.name, res.StatusCode, truncate(string(body), 200))
	}
	if res.ContentLength > 0 && file.size > 0 && res.ContentLength != file.size {
		return 0, fmt.Errorf("download %s: Play offered %d bytes but advertised %d; retry", file.name, res.ContentLength, file.size)
	}

	s1, s256 := sha1.New(), sha256.New()
	total := orZero(res.ContentLength)
	if total == 0 {
		total = file.size
	}
	bar := newProgress(progress, total)
	n, err := io.Copy(io.MultiWriter(f, s1, s256), io.TeeReader(res.Body, bar))
	if err != nil {
		return 0, fmt.Errorf("download %s interrupted after %s: %w", file.name, humanBytes(n), err)
	}
	if file.size > 0 && n != file.size {
		return 0, fmt.Errorf("download %s incomplete: got %d of %d bytes", file.name, n, file.size)
	}
	bar.done()

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, fmt.Errorf("cannot rewind %s: %w", file.name, err)
	}
	magic := make([]byte, 4)
	if _, err := io.ReadFull(f, magic); err != nil || string(magic) != "PK\x03\x04" {
		return 0, fmt.Errorf("downloaded %s is not an APK (no ZIP header); Play may have served an error page", file.name)
	}
	if file.sha256 != nil && !equalBytes(s256.Sum(nil), file.sha256) {
		return 0, fmt.Errorf("checksum mismatch on %s: SHA-256 of the download does not match Google's; file discarded", file.name)
	}
	if file.sha1 != nil && !equalBytes(s1.Sum(nil), file.sha1) {
		return 0, fmt.Errorf("checksum mismatch on %s: SHA-1 of the download does not match Google's; file discarded", file.name)
	}
	return n, nil
}

// collect downloads every artifact into one directory and returns it.
func collect(ctx context.Context, dl *delivery, files []remoteFile, hc *http.Client, progress io.Writer) (string, int64, error) {
	dir, err := os.MkdirTemp("", "apk-dl-splits-")
	if err != nil {
		return "", 0, err
	}
	var total int64
	for _, file := range files {
		f, err := os.Create(filepath.Join(dir, file.name))
		if err != nil {
			os.RemoveAll(dir)
			return "", 0, err
		}
		n, err := download(ctx, f, file, dl, hc, progress)
		f.Close()
		if err != nil {
			os.RemoveAll(dir)
			return "", 0, err
		}
		total += n
	}
	return dir, total, nil
}

// writeAPKS packs already-verified APKs into one container, base first.
func writeAPKS(dst *os.File, dir string, files []remoteFile) (int64, error) {
	zw := zip.NewWriter(dst)
	for _, file := range files {
		src, err := os.Open(filepath.Join(dir, file.name))
		if err != nil {
			return 0, err
		}
		info, err := src.Stat()
		if err != nil {
			src.Close()
			return 0, err
		}
		hdr := &zip.FileHeader{Name: file.name, Method: zip.Store, Modified: info.ModTime()}
		// bundletool needs the split name recorded to install the set.
		hdr.SetMode(0o644)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			src.Close()
			return 0, err
		}
		if _, err := io.Copy(w, src); err != nil {
			src.Close()
			return 0, err
		}
		src.Close()
	}
	if err := zw.Close(); err != nil {
		return 0, err
	}
	info, err := dst.Stat()
	if err != nil {
		return 0, err
	}
	return info.Size(), nil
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
