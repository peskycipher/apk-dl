package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/peskycipher/apk-dl/internal/gplay"
	"google.golang.org/protobuf/proto"
)

// Base URLs are variables only so tests can point them at a fake Play
// service; production always talks to Google.
var (
	checkinURL = "https://android.clients.google.com/checkin"
	authURL    = "https://android.clients.google.com/auth"
	// fdfeBaseURL serves checkin-adjacent calls; delivery is served by the
	// frontend host, which is where every working client asks for it.
	fdfeBaseURL     = "https://android.clients.google.com/fdfe/"
	deliveryBaseURL = "https://play-fe.googleapis.com/fdfe/"
)

const (

	// playClientSig is com.android.vending's signing certificate. Google's auth
	// endpoint uses it to decide which app is asking for a token.
	playClientSig = "38918a453d07199354f8b19af05ec6562ced5788"
	playScope     = "oauth2:https://www.googleapis.com/auth/googleplay"
)

// errAuth marks a rejected credential: the one Play failure the user can fix.
var errAuth = errors.New("Google rejected the Play credentials")

// playError is an error message Play itself returned, already localized.
type playError struct {
	endpoint string
	message  string
}

func (e *playError) Error() string { return e.endpoint + ": " + e.message }

type httpError struct {
	endpoint string
	status   int
	body     string
}

func (e *httpError) Error() string {
	return fmt.Sprintf("%s: HTTP %d: %s", e.endpoint, e.status, truncate(e.body, 200))
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// creds are the token the user supplies. An AAS token is exchanged for a
// short-lived AUTH token; an AUTH token is used as-is.
type creds struct {
	email  string
	token  string
	isAUTH bool
}

// appInfo is the subset of Play's details response apk-dl reports.
type appInfo struct {
	Package     string
	Title       string
	Developer   string
	VersionName string
	VersionCode int32
	InstallSize int64
	TargetSDK   int32
	Free        bool
	// CertDigests are the SHA-256 hashes of the publisher's signing
	// certificates, as Play reports them.
	CertDigests []string
}

// remoteFile is one downloadable APK plus Google's own hashes for it.
type remoteFile struct {
	name   string // split name, empty for the base APK
	size   int64
	sha1   []byte
	sha256 []byte
	url    string
}

// delivery is the resolved download plan for one version code: exactly one
// complete APK, plus the cookies its URL requires.
type delivery struct {
	packageName string
	base        remoteFile
	splits      []remoteFile
	cookies     []*http.Cookie
	userAgent   string // the same client identity the delivery was requested with
}

// files is every artifact the install needs, base first.
func (d *delivery) files() []remoteFile {
	return append([]remoteFile{d.base}, d.splits...)
}

type client struct {
	http      *http.Client
	device    device
	token     string // Play AUTH token
	gsfID     uint64
	consist   string
	cfgToken  string
	dfeCookie string
	verbose   func(string, ...any)
}

func newClient(verbose func(string, ...any)) *client {
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	return &client{
		http:    &http.Client{Transport: transport},
		device:  defaultDevice(35),
		verbose: verbose,
	}
}

func (c *client) logf(format string, args ...any) {
	if c.verbose != nil {
		c.verbose(format, args...)
	}
}

// login performs the once-per-session Play handshake: mint an anonymous device
// identity, register the device configuration, exchange the user's token, and
// read the storefront cookie Play expects on later calls.
func (c *client) login(ctx context.Context, cr creds) error {
	if err := c.checkin(ctx); err != nil {
		return err
	}
	if err := c.uploadDeviceConfig(ctx); err != nil {
		return err
	}
	token, err := c.authToken(ctx, cr)
	if err != nil {
		return err
	}
	c.token = token
	return c.toc(ctx)
}

func (c *client) baseHeaders() http.Header {
	h := http.Header{}
	h.Set("User-Agent", c.device.userAgent())
	h.Set("Accept-Language", c.device.lang+"-"+strings.ToUpper(c.device.country))
	h.Set("X-DFE-Encoded-Targets", dfeTargets)
	h.Set("X-DFE-Phenotype", dfePhenotype)
	h.Set("X-DFE-Client-Id", "am-android-google")
	h.Set("X-DFE-Network-Type", "4")
	h.Set("X-DFE-Content-Filters", "")
	h.Set("X-DFE-Request-Params", "timeoutMs=4000")
	h.Set("X-DFE-UserLanguages", c.device.lang+"_"+strings.ToUpper(c.device.country))
	h.Set("X-DFE-MCCMNC", "310")
	h.Set("X-Limit-Ad-Tracking-Enabled", "false")
	if c.token != "" {
		h.Set("Authorization", "Bearer "+c.token)
	}
	if c.gsfID != 0 {
		h.Set("X-DFE-Device-Id", strconv.FormatUint(c.gsfID, 16))
	}
	if c.consist != "" {
		h.Set("X-DFE-Device-Checkin-Consistency-Token", c.consist)
	}
	if c.cfgToken != "" {
		h.Set("X-DFE-Device-Config-Token", c.cfgToken)
	}
	if c.dfeCookie != "" {
		h.Set("X-DFE-Cookie", c.dfeCookie)
	}
	return h
}

func (c *client) checkin(ctx context.Context) error {
	body, err := proto.Marshal(c.device.checkinRequest())
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, checkinURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header = c.baseHeaders()
	req.Header.Set("Content-Type", "application/x-protobuf")

	c.logf("checkin: registering device %s", c.device.model)
	res, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("checkin: %w", err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if err != nil {
		return fmt.Errorf("checkin: reading response: %w", err)
	}
	if res.StatusCode != http.StatusOK {
		return &httpError{"checkin", res.StatusCode, string(raw)}
	}
	var out gplay.AndroidCheckinResponse
	if err := proto.Unmarshal(raw, &out); err != nil {
		return fmt.Errorf("checkin: malformed response: %w", err)
	}
	if out.GetAndroidId() == 0 {
		return fmt.Errorf("checkin: Play returned no device id")
	}
	c.gsfID = out.GetAndroidId()
	c.consist = out.GetDeviceCheckinConsistencyToken()
	c.logf("checkin: device id %x", c.gsfID)
	return nil
}

func (c *client) uploadDeviceConfig(ctx context.Context) error {
	body, err := proto.Marshal(&gplay.UploadDeviceConfigRequest{
		DeviceConfiguration: c.device.deviceConfiguration(),
		Manufacturer:        proto.String(c.device.manufacturer),
	})
	if err != nil {
		return err
	}
	wrapper, err := c.fdfe(ctx, http.MethodPost, "uploadDeviceConfig", nil, body, "application/x-protobuf")
	if err != nil {
		return err
	}
	c.cfgToken = wrapper.GetPayload().GetUploadDeviceConfigResponse().GetUploadDeviceConfigToken()
	if c.cfgToken == "" {
		c.logf("uploadDeviceConfig: no config token returned")
	}
	return nil
}

// authToken turns the supplied credential into a Play AUTH token. An AAS token
// is exchanged; an AUTH token is used as-is.
func (c *client) authToken(ctx context.Context, cr creds) (string, error) {
	if cr.isAUTH {
		return cr.token, nil
	}
	form := url.Values{
		"Token":                        {cr.token},
		"Email":                        {cr.email},
		"service":                      {playScope},
		"app":                          {"com.android.vending"},
		"client_sig":                   {playClientSig},
		"callerPkg":                    {"com.android.vending"},
		"callerSig":                    {playClientSig},
		"google_play_services_version": {strconv.FormatInt(c.device.gsfVersion, 10)},
		"sdk_version":                  {strconv.Itoa(c.device.sdk)},
		"device_country":               {c.device.country},
		"lang":                         {c.device.lang},
		"has_permission":               {"1"},
		"add_account":                  {"1"},
		"accountType":                  {"HOSTED_OR_GOOGLE"},
		"source":                       {"android"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, authURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", fmt.Sprintf("GoogleAuth/1.4 (%s %s)", c.device.deviceID, c.device.buildID))
	req.Header.Set("app", "com.android.vending")
	req.Header.Set("device", strconv.FormatUint(c.gsfID, 16))

	c.logf("auth: exchanging the AAS token for a Play session")
	res, err := c.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("auth: %w", err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("auth: reading response: %w", err)
	}
	values := parseForm(string(raw))
	if problem := values.Get("Error"); problem != "" {
		switch problem {
		case "BadAuthentication", "NeedsBrowser", "InvalidSecondFactor":
			return "", fmt.Errorf("%w: the token is not valid for %s (%s); obtain a fresh AAS token", errAuth, cr.email, problem)
		}
		return "", fmt.Errorf("%w: %s", errAuth, problem)
	}
	if token := values.Get("Auth"); token != "" {
		return token, nil
	}
	if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden {
		return "", fmt.Errorf("%w: HTTP %d from the auth endpoint", errAuth, res.StatusCode)
	}
	return "", fmt.Errorf("auth: no session token returned (HTTP %d): %s", res.StatusCode, truncate(string(raw), 200))
}

// parseForm parses the newline-separated key=value reply of the auth endpoint.
func parseForm(s string) url.Values {
	values := make(url.Values)
	for _, line := range strings.Split(s, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok {
			values.Add(key, value)
		}
	}
	return values
}

// toc reads the storefront cookie, and refuses an account that still has to
// accept the Play terms of service: accepting them is the account owner's call.
func (c *client) toc(ctx context.Context) error {
	wrapper, err := c.fdfe(ctx, http.MethodGet, "toc", nil, nil, "")
	if err != nil {
		return err
	}
	toc := wrapper.GetPayload().GetTocResponse()
	if toc.GetTosToken() != "" {
		return fmt.Errorf("this Google account has not accepted the Google Play terms of service; open the Play Store once on a device signed into it, then retry")
	}
	c.dfeCookie = toc.GetCookie()
	return nil
}

func (c *client) details(ctx context.Context, packageName string) (*appInfo, error) {
	wrapper, err := c.fdfe(ctx, http.MethodGet, "details", url.Values{"doc": {packageName}}, nil, "")
	if err != nil {
		return nil, err
	}
	item := wrapper.GetPayload().GetDetailsResponse().GetItem()
	ad := item.GetDetails().GetAppDetails()
	if ad == nil {
		return nil, fmt.Errorf("%s: Play returned no app details; the package may not exist or may not be available in this account's country", packageName)
	}
	info := &appInfo{
		Package:     firstNonEmpty(ad.GetPackageName(), packageName),
		Title:       item.GetTitle(),
		Developer:   firstNonEmpty(ad.GetDeveloperName(), item.GetCreator()),
		VersionName: ad.GetVersionString(),
		VersionCode: ad.GetVersionCode(),
		InstallSize: ad.GetInstallationSize(),
		TargetSDK:   ad.GetTargetSdkVersion(),
	}
	if offers := item.GetOffer(); len(offers) > 0 {
		info.Free = offers[0].GetMicros() == 0
	}
	for _, set := range ad.GetCertificateSet() {
		for _, digest := range set.GetSha256() {
			info.CertDigests = append(info.CertDigests, normalizeHashHex(digest))
		}
	}
	for _, digest := range ad.GetCertificateHash() {
		info.CertDigests = append(info.CertDigests, normalizeHashHex(digest))
	}
	return info, nil
}

// acquireDelivery resolves a version code to a download URL and Google's
// hashes. A free app must be "acquired" once before Play releases a URL.
func (c *client) acquireDelivery(ctx context.Context, packageName string, versionCode int32) (*delivery, error) {
	// A zero version means details did not describe the app: asking for it would
	// only produce Play's catch-all error. It is a client-identity problem, and
	// saying so beats guessing.
	if versionCode <= 0 {
		return nil, fmt.Errorf("%s: Play returned no version to request; the client identity is out of date (bump vendingVersionCode in device.go)", packageName)
	}
	query := url.Values{
		"ot":  {"1"},
		"doc": {packageName},
		"vc":  {strconv.Itoa(int(versionCode))},
	}
	wrapper, err := c.fdfeAt(ctx, deliveryBaseURL, http.MethodGet, "delivery", query, nil, "")
	var data *gplay.AndroidAppDeliveryData
	if err == nil {
		data = wrapper.GetPayload().GetDeliveryResponse().GetAppDeliveryData()
	}
	var deliveryErr error
	if err != nil {
		// Play answers "not acquired yet" as an error on a free app that has
		// never been bought. Acquire, then retry; keep the reason for the
		// failure message in case acquiring does not fix it.
		var perr *playError
		if !errors.As(err, &perr) {
			return nil, err
		}
		deliveryErr = err
		c.logf("delivery: %s", perr.message)
	}
	if data.GetDownloadUrl() == "" {
		c.logf("delivery: acquiring %s@%d", packageName, versionCode)
		data, err = c.purchase(ctx, packageName, versionCode)
		if err != nil {
			if deliveryErr != nil {
				return nil, fmt.Errorf("%w (delivery said: %s)", err, deliveryErrorText(deliveryErr))
			}
			return nil, err
		}
	}
	if data.GetDownloadUrl() == "" {
		return nil, &playError{"delivery", fmt.Sprintf("%s: Play returned no download URL for version %d; the app may be paid, pre-registered or unavailable for this device", packageName, versionCode)}
	}
	out := &delivery{packageName: packageName, userAgent: c.device.userAgent()}
	for _, ck := range data.GetDownloadAuthCookie() {
		out.cookies = append(out.cookies, &http.Cookie{Name: ck.GetName(), Value: ck.GetValue()})
	}
	out.base = remoteFile{
		name:   "base.apk",
		size:   data.GetDownloadSize(),
		sha1:   normalizeHash(data.GetSha1(), 20),
		sha256: normalizeHash(data.GetSha256(), 32),
		url:    data.GetDownloadUrl(),
	}
	// An app published as an Android App Bundle arrives as base + split files,
	// each useless alone. They are all downloaded and packaged together.
	for _, sp := range data.GetSplitDeliveryData() {
		if sp.GetDownloadUrl() == "" {
			return nil, fmt.Errorf("%s: Play listed split %q without a download URL", packageName, sp.GetName())
		}
		out.splits = append(out.splits, remoteFile{
			name:   "split_" + sp.GetName() + ".apk",
			size:   sp.GetDownloadSize(),
			sha1:   normalizeHash(sp.GetSha1(), 20),
			sha256: normalizeHash(sp.GetSha256(), 32),
			url:    sp.GetDownloadUrl(),
		})
	}
	return out, nil
}

func (c *client) purchase(ctx context.Context, packageName string, versionCode int32) (*gplay.AndroidAppDeliveryData, error) {
	// Play reads the purchase parameters from the form body, not the query
	// string; sending them in the URL is answered with DF-DFERH-01.
	if versionCode <= 0 {
		return nil, fmt.Errorf("%s: refusing to acquire without a version code", packageName)
	}
	form := url.Values{
		"ot":  {"1"},
		"doc": {packageName},
		"vc":  {strconv.Itoa(int(versionCode))},
	}
	wrapper, err := c.fdfe(ctx, http.MethodPost, "purchase", nil, []byte(form.Encode()), "application/x-www-form-urlencoded; charset=UTF-8")
	if err != nil {
		return nil, err
	}
	buy := wrapper.GetPayload().GetBuyResponse()
	if data := buy.GetPurchaseStatusResponse().GetAppDeliveryData(); data.GetDownloadUrl() != "" {
		return data, nil
	}
	if tok := buy.GetEncodedDeliveryToken(); tok != "" {
		form.Set("dtok", tok)
		wrapper, err := c.fdfeAt(ctx, deliveryBaseURL, http.MethodGet, "delivery", form, nil, "")
		if err != nil {
			return nil, err
		}
		if st := wrapper.GetPayload().GetDeliveryResponse().GetStatus(); st != 1 {
			return nil, &playError{"delivery", fmt.Sprintf("%s: delivery status %d", packageName, st)}
		}
		return wrapper.GetPayload().GetDeliveryResponse().GetAppDeliveryData(), nil
	}
	if msg := buy.GetPurchaseStatusResponse().GetStatusMsg(); msg != "" {
		return nil, &playError{"purchase", msg}
	}
	return nil, fmt.Errorf("%s: Play refused the acquisition", packageName)
}

func (c *client) fdfe(ctx context.Context, method, endpoint string, query url.Values, body []byte, contentType string) (*gplay.ResponseWrapper, error) {
	return c.fdfeAt(ctx, fdfeBaseURL, method, endpoint, query, body, contentType)
}

// fdfeAt performs one fdfe call against a given frontend base URL.
func (c *client) fdfeAt(ctx context.Context, base, method, endpoint string, query url.Values, body []byte, contentType string) (*gplay.ResponseWrapper, error) {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	target := base + endpoint
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, target, r)
	if err != nil {
		return nil, err
	}
	req.Header = c.baseHeaders()
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	} else if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
	}

	c.logf("%s %s", method, endpoint)
	res, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", endpoint, err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 32<<20))
	if err != nil {
		return nil, fmt.Errorf("%s: reading response: %w", endpoint, err)
	}
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		if msg := wrapperMessage(raw); msg != "" {
			return nil, fmt.Errorf("%w: %s", errAuth, msg)
		}
		return nil, fmt.Errorf("%w: HTTP %d from %s", errAuth, res.StatusCode, endpoint)
	case http.StatusNotFound:
		return nil, fmt.Errorf("%s: no such package on this account's storefront; check the package ID, or the app may not be published in this account's country", endpoint)
	default:
		// Play reports its own error inside a protobuf envelope even on 4xx;
		// surface that text instead of the raw bytes.
		if msg := wrapperMessage(raw); msg != "" {
			return nil, &httpError{endpoint, res.StatusCode, msg}
		}
		return nil, &httpError{endpoint, res.StatusCode, string(raw)}
	}
	var wrapper gplay.ResponseWrapper
	if err := proto.Unmarshal(raw, &wrapper); err != nil {
		return nil, fmt.Errorf("%s: malformed response: %w", endpoint, err)
	}
	if msg := wrapper.GetCommands().GetDisplayErrorMessage(); msg != "" {
		return nil, &playError{endpoint, msg}
	}
	return &wrapper, nil
}

// wrapperMessage pulls Play's error text out of an envelope sent with a
// non-200 status, without failing if the body is not an envelope.
func wrapperMessage(raw []byte) string {
	var wrapper gplay.ResponseWrapper
	if proto.Unmarshal(raw, &wrapper) != nil {
		return ""
	}
	return wrapper.GetCommands().GetDisplayErrorMessage()
}

func normalizeHash(s string, want int) []byte {
	if s = strings.TrimSpace(s); s == "" {
		return nil
	}
	if len(s) == want*2 {
		if b, err := hex.DecodeString(s); err == nil {
			return b
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == want {
			return b
		}
	}
	return nil
}

// deliveryErrorText keeps a nested delivery reason readable inside a bigger
// error message.
func deliveryErrorText(err error) string {
	var perr *playError
	if errors.As(err, &perr) {
		return perr.message
	}
	return err.Error()
}

// normalizeHashHex turns Play's certificate hash (raw bytes, sometimes base64)
// into lowercase hex, the form apksigner prints.
func normalizeHashHex(s string) string {
	if raw := normalizeHash(s, 32); len(raw) == 32 {
		const digits = "0123456789abcdef"
		out := make([]byte, 64)
		for i, b := range raw {
			out[i*2], out[i*2+1] = digits[b>>4], digits[b&0xf]
		}
		return string(out)
	}
	return strings.ToLower(strings.TrimSpace(s))
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
