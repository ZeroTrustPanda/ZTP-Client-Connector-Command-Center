package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------- config

// Config is everything the user can set. It is saved as config.json in the data folder.
type Config struct {
	VanityDomain    string  `json:"vanity_domain"`
	ClientID        string  `json:"client_id"`
	ClientSecret    string  `json:"client_secret,omitempty"` // never written by this version; see ConfigStore
	Cloud           string  `json:"cloud"`
	TokenURL        string  `json:"token_url"`
	APIBase         string  `json:"api_base"`
	CABundle        string  `json:"ca_bundle"`
	PageSize        int     `json:"page_size"`
	IntervalMinutes int     `json:"interval_minutes"`
	StaleDays       int     `json:"stale_days"`
	GraceDays       float64 `json:"grace_days"`
	SetupDone       bool    `json:"setup_done"`
	CleanupDays     int     `json:"cleanup_days"`
	TourDone        bool    `json:"tour_done"`
	SecretSaved     bool    `json:"secret_saved,omitempty"` // a client secret is in the encrypted vault
}

const maxPageSize = 5000

func defaultConfig() Config {
	return Config{PageSize: maxPageSize, IntervalMinutes: 60, StaleDays: 30, GraceDays: 7}
}

// envMap lists the settings that environment variables can supply. They win over saved values.
var envMap = map[string]string{
	"client_id": "ZSCALER_CLIENT_ID", "client_secret": "ZSCALER_CLIENT_SECRET",
	"vanity_domain": "ZSCALER_VANITY_DOMAIN", "cloud": "ZSCALER_CLOUD",
}

// ConfigStore holds the saved configuration and writes it back on every change.
//
// The client secret is not part of config.json. It lives in the encrypted vault, or comes from
// the environment. A config.json written by an earlier version may still hold a readable secret:
// it keeps working, is reported as "legacy", and is moved into the vault and removed from the
// file as soon as a password is set.
type ConfigStore struct {
	mu      sync.RWMutex
	path    string
	persist bool
	c       Config
	vault   *Vault
	legacy  string // the readable secret found in an old config.json, until it is moved
}

// NewConfigStore loads config.json, or starts from the defaults when it is missing or unreadable.
func NewConfigStore(path string, persist bool) *ConfigStore {
	cs := &ConfigStore{path: path, persist: persist, c: defaultConfig(),
		vault: NewVault(filepath.Join(filepath.Dir(path), vaultFile), persist)}
	if !persist {
		return cs
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return cs
	}
	if err := json.Unmarshal(b, &cs.c); err != nil {
		quarantine(path, err)
		cs.c = defaultConfig()
	}
	cs.legacy = cs.c.ClientSecret
	return cs
}

// LegacySecret reports whether a readable secret from an earlier version is still in config.json.
func (cs *ConfigStore) LegacySecret() bool {
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	return cs.legacy != ""
}

// SecretStored reports whether a client secret has been saved, even if it is locked right now.
func (cs *ConfigStore) SecretStored() bool {
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	return cs.c.SecretSaved || cs.c.ClientSecret != ""
}

// Locked reports whether a saved secret is waiting for the password.
func (cs *ConfigStore) Locked() bool {
	return os.Getenv(envMap["client_secret"]) == "" && cs.vault.Exists() && !cs.vault.Unlocked() && cs.SecretStored() && !cs.LegacySecret()
}

// Effective returns the config with environment-variable overrides and defaults applied.
func (cs *ConfigStore) Effective() Config {
	cs.mu.RLock()
	c := cs.c
	cs.mu.RUnlock()
	if s := cs.vault.Get(secretClient); s != "" {
		c.ClientSecret = s
	}
	for key, dst := range map[string]*string{"client_id": &c.ClientID, "client_secret": &c.ClientSecret,
		"vanity_domain": &c.VanityDomain, "cloud": &c.Cloud} {
		if v := os.Getenv(envMap[key]); v != "" {
			*dst = v
		}
	}
	if c.PageSize <= 0 {
		c.PageSize = maxPageSize
	}
	if !slices.Contains(staleChoices, c.StaleDays) {
		c.StaleDays = 30
	}
	if c.GraceDays < 0 {
		c.GraceDays = 7
	}
	return c
}

// Update changes the saved config and writes it to disk.
func (cs *ConfigStore) Update(fn func(*Config)) error {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	fn(&cs.c)
	if !cs.persist {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(cs.path), 0o700); err != nil {
		return err
	}
	// A secret goes into the vault as soon as the vault is open, and leaves this struct.
	if cs.c.ClientSecret != "" && cs.vault.Unlocked() {
		if err := cs.vault.Set(secretClient, cs.c.ClientSecret); err != nil {
			return err
		}
		cs.c.ClientSecret, cs.c.SecretSaved, cs.legacy = "", true, ""
	}
	// Only a secret that an earlier version already left in the file may stay there. A new one
	// that could not be encrypted is kept in memory for this run and never written.
	out := cs.c
	if out.ClientSecret != cs.legacy {
		out.ClientSecret = ""
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(cs.path, b)
}

// Protect moves a secret left in config.json by an earlier version into the open vault.
func (cs *ConfigStore) Protect() error {
	return cs.Update(func(*Config) {})
}

// ForgetSecret removes every saved copy of the client secret (used by --reset-secret).
func (cs *ConfigStore) ForgetSecret() error {
	if err := cs.vault.Reset(); err != nil {
		return err
	}
	cs.mu.Lock()
	cs.legacy = ""
	cs.mu.Unlock()
	return cs.Update(func(c *Config) { c.ClientSecret, c.SecretSaved = "", false })
}

// Configured reports whether there is enough to sign in.
func (c Config) Configured() bool {
	return c.ClientID != "" && c.ClientSecret != "" && (c.VanityDomain != "" || c.TokenURL != "")
}

var (
	reVanitySuffix = regexp.MustCompile(`\.(zslogin\w*|zidentitygov)\.(net|us)$`)
	reVanity       = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	reCloud        = regexp.MustCompile(`^[a-z0-9]*$`)
)

// vanity returns the vanity domain reduced to its first label: "acme" from "https://acme.zslogin.net/".
func (c Config) vanity() string {
	v := strings.ToLower(strings.TrimSpace(c.VanityDomain))
	v = strings.TrimPrefix(strings.TrimPrefix(v, "https://"), "http://")
	v, _, _ = strings.Cut(v, "/")
	return reVanitySuffix.ReplaceAllString(v, "")
}

func (c Config) cloud() string { return strings.ToLower(strings.TrimSpace(c.Cloud)) }

// Validate rejects settings that would send the client secret or a token anywhere but the
// address the user means: the vanity domain and cloud become part of a host name, so they may
// only hold letters, digits and hyphens, and URL overrides must be https.
func (c Config) Validate() error {
	if v := c.vanity(); c.VanityDomain != "" && !reVanity.MatchString(v) {
		return &APIError{msg: "The vanity domain can only contain letters, digits and hyphens, for example acme (from acme.zslogin.net)."}
	}
	if !reCloud.MatchString(c.cloud()) {
		return &APIError{msg: "The cloud name can only contain letters and digits."}
	}
	for name, raw := range map[string]string{"Token URL override": c.TokenURL, "API base override": c.APIBase} {
		if err := checkOverrideURL(name, raw); err != nil {
			return err
		}
	}
	return nil
}

func checkOverrideURL(name, raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return &APIError{msg: name + " must be a full address such as https://host/path."}
	}
	if u.Scheme == "https" || (u.Scheme == "http" && isLoopbackHost(u.Hostname())) {
		return nil
	}
	return &APIError{msg: name + " must start with https://."}
}

func isLoopbackHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// Endpoints returns the token URL and the API base for the configured vanity domain and cloud.
func (c Config) Endpoints() (tokenURL, apiBase string) {
	v := c.vanity()
	switch cl := c.cloud(); cl {
	case "", "production", "prod", "zscaler":
		tokenURL, apiBase = "https://"+v+".zslogin.net/oauth2/v1/token", "https://api.zsapi.net"
	case "gov":
		tokenURL, apiBase = "https://"+v+".zidentitygov.net/oauth2/v1/token", "https://api.zscalergov.net"
	case "govus":
		tokenURL, apiBase = "https://"+v+".zidentitygov.us/oauth2/v1/token", "https://api.zscalergov.us"
	default:
		tokenURL, apiBase = "https://"+v+".zslogin"+cl+".net/oauth2/v1/token", "https://api."+cl+".zsapi.net"
	}
	if s := strings.TrimSpace(c.TokenURL); s != "" {
		tokenURL = s
	}
	if s := strings.TrimSpace(c.APIBase); s != "" {
		apiBase = s
	}
	return tokenURL, strings.TrimRight(apiBase, "/")
}

// tokenHost is the host the client secret is sent to.
func (c Config) tokenHost() string {
	t, _ := c.Endpoints()
	u, err := url.Parse(t)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Host)
}

// ---------------------------------------------------------------- client

// APIError is an error whose text is written for the person using the app.
// Status is the HTTP status of the response that caused it, or 0.
type APIError struct {
	Status int
	msg    string
}

func (e *APIError) Error() string { return e.msg }

// statusOf returns the HTTP status carried by err, or 0.
func statusOf(err error) int {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Status
	}
	return 0
}

const (
	audience         = "https://api.zscaler.com"
	devicesPath      = "/zcc/papi/public/v1/getDevices"
	maxResponseBytes = 256 << 20
	maxRetryWait     = 120 * time.Second
)

// OneAPIClient talks to the Client Connector API through Zscaler OneAPI.
type OneAPIClient struct {
	c  Config
	hc *http.Client

	mu       sync.Mutex // guards the token, so one client can serve a pull and a manual refresh at once
	token    string
	tokenExp time.Time
}

// NewOneAPIClient checks the settings and builds a client. Certificate checks are always on.
func NewOneAPIClient(c Config) (*OneAPIClient, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	tr := http.DefaultTransport.(*http.Transport).Clone() // honours HTTPS_PROXY
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if c.CABundle != "" {
		pem, err := os.ReadFile(c.CABundle)
		if err != nil {
			return nil, &APIError{msg: "Could not read CA bundle: " + err.Error()}
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, &APIError{msg: "CA bundle has no PEM certificates."}
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	return &OneAPIClient{c: c, hc: &http.Client{Transport: tr, Timeout: 90 * time.Second}}, nil
}

// sleepCtx waits for d, or returns early with the context's error.
func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// do sends a request, retrying network errors, 429 and 5xx up to retries times.
func (o *OneAPIClient) do(ctx context.Context, newReq func() (*http.Request, error), retries int) ([]byte, error) {
	for attempt := 0; ; attempt++ {
		req, err := newReq()
		if err != nil {
			return nil, err
		}
		body, status, retryAfter, err := o.roundTrip(req.WithContext(ctx))
		if err == nil && status >= 200 && status < 300 {
			return body, nil
		}
		if ctx.Err() != nil {
			return nil, &APIError{msg: "The request was cancelled."}
		}
		retryable := err != nil || status == http.StatusTooManyRequests || status >= 500
		if !retryable || attempt >= retries {
			if err != nil {
				return nil, &APIError{msg: fmt.Sprintf("Network error reaching %s: %v", req.URL.Host, err)}
			}
			snippet := string(body)
			if len(snippet) > 400 {
				snippet = snippet[:400]
			}
			return nil, &APIError{Status: status, msg: fmt.Sprintf("HTTP %d from %s: %s", status, req.URL.Path, strings.TrimSpace(snippet))}
		}
		wait := time.Duration(2<<attempt) * time.Second
		if err == nil {
			wait = time.Duration(3<<attempt) * time.Second
			if retryAfter > 0 {
				wait = retryAfter
			}
			log.Printf("HTTP %d, retrying in %s", status, wait.Round(time.Second))
		}
		if err := sleepCtx(ctx, min(wait, maxRetryWait)); err != nil {
			return nil, &APIError{msg: "The request was cancelled."}
		}
	}
}

// roundTrip sends one request and reads the whole response body.
func (o *OneAPIClient) roundTrip(req *http.Request) (body []byte, status int, retryAfter time.Duration, err error) {
	resp, err := o.hc.Do(req)
	if err != nil {
		return nil, 0, 0, err
	}
	defer resp.Body.Close()
	body, err = io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, 0, 0, fmt.Errorf("reading the response: %w", err)
	}
	if len(body) > maxResponseBytes {
		return nil, 0, 0, fmt.Errorf("the response is larger than %d MB", maxResponseBytes>>20)
	}
	if n, convErr := strconv.Atoi(resp.Header.Get("Retry-After")); convErr == nil && n > 0 {
		retryAfter = time.Duration(n) * time.Second
	}
	return body, resp.StatusCode, retryAfter, nil
}

// Token returns a bearer token, signing in again when the cached one is about to expire.
func (o *OneAPIClient) Token(ctx context.Context) (string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.token != "" && time.Now().Before(o.tokenExp.Add(-60*time.Second)) {
		return o.token, nil
	}
	if o.c.ClientID == "" || o.c.ClientSecret == "" {
		return "", &APIError{msg: "Client ID and client secret are required."}
	}
	tokenURL, _ := o.c.Endpoints()
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {o.c.ClientID},
		"client_secret": {o.c.ClientSecret}, "audience": {audience}}.Encode()
	body, err := o.do(ctx, func() (*http.Request, error) {
		r, err := http.NewRequest(http.MethodPost, tokenURL, strings.NewReader(form))
		if err != nil {
			return nil, err
		}
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Accept", "application/json")
		return r, nil
	}, 2)
	if err != nil {
		return "", err
	}
	var j struct {
		AccessToken string      `json:"access_token"`
		ExpiresIn   json.Number `json:"expires_in"`
	}
	if json.Unmarshal(body, &j) != nil || j.AccessToken == "" {
		return "", &APIError{msg: "Token endpoint did not return an access_token."}
	}
	exp, _ := j.ExpiresIn.Int64()
	if exp <= 0 {
		exp = 3600
	}
	o.token, o.tokenExp = j.AccessToken, time.Now().Add(time.Duration(exp)*time.Second)
	return o.token, nil
}

// authed sends an authenticated request. A 401 means the token expired before the request was
// acted on, so it signs in again and sends the request once more.
func (o *OneAPIClient) authed(ctx context.Context, method, u string, payload []byte, hdr map[string]string, retries int) ([]byte, error) {
	for attempt := 0; ; attempt++ {
		tok, err := o.Token(ctx)
		if err != nil {
			return nil, err
		}
		body, err := o.do(ctx, func() (*http.Request, error) {
			r, err := http.NewRequest(method, u, bytes.NewReader(payload))
			if err != nil {
				return nil, err
			}
			r.Header.Set("Authorization", "Bearer "+tok)
			for k, v := range hdr {
				r.Header.Set(k, v)
			}
			return r, nil
		}, retries)
		if statusOf(err) == http.StatusUnauthorized && attempt == 0 {
			o.mu.Lock()
			if o.token == tok { // not already replaced by another caller
				o.token = ""
			}
			o.mu.Unlock()
			continue
		}
		return body, err
	}
}

// getRaw does an authenticated GET.
func (o *OneAPIClient) getRaw(ctx context.Context, u, accept string, retries int, hdr map[string]string) ([]byte, error) {
	h := map[string]string{"Accept": accept}
	for k, v := range hdr {
		h[k] = v
	}
	return o.authed(ctx, http.MethodGet, u, nil, h, retries)
}

// postJSON sends an authenticated POST. It is never retried after the API has acted on it,
// so an action is not sent twice.
func (o *OneAPIClient) postJSON(ctx context.Context, u string, body any) ([]byte, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return o.authed(ctx, http.MethodPost, u, payload,
		map[string]string{"Content-Type": "application/json", "Accept": "application/json"}, 0)
}

// getJSON does an authenticated GET and decodes the JSON answer. An empty body is an empty list.
func (o *OneAPIClient) getJSON(ctx context.Context, u string) (any, error) {
	body, err := o.getRaw(ctx, u, "application/json", 4, nil)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return []any{}, nil
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, &APIError{msg: "The API returned invalid JSON: " + err.Error()}
	}
	return v, nil
}

// FetchDevices pages through getDevices. It stops on an empty page, a short page, or a page
// that repeats devices already seen. progress, if set, is called after every page.
func (o *OneAPIClient) FetchDevices(ctx context.Context, pageSize, maxPages int, progress func(n, page int)) ([]map[string]any, error) {
	_, api := o.c.Endpoints()
	ps := pageSize
	if ps <= 0 {
		ps = o.c.PageSize
	}
	if ps <= 0 || ps > maxPageSize {
		ps = maxPageSize
	}
	var out []map[string]any
	seen := map[string]bool{}
	firstLen := -1
	for page := 1; page <= maxPages; page++ {
		v, err := o.getJSON(ctx, fmt.Sprintf("%s%s?page=%d&pageSize=%d", api, devicesPath, page, ps))
		if err != nil {
			return nil, err
		}
		items := listItems(v, "devices", "list", "data")
		if len(items) == 0 {
			break
		}
		newIDs, before := 0, len(out)
		for _, it := range items {
			m, ok := it.(map[string]any)
			if !ok {
				continue
			}
			id := getStr(m, "udid")
			if id == "" || !seen[id] {
				newIDs++
			}
			if id != "" {
				seen[id] = true
			}
			out = append(out, m)
		}
		if newIDs == 0 { // same page served again
			out = out[:before]
			break
		}
		if progress != nil {
			progress(len(out), page)
		}
		if firstLen < 0 {
			firstLen = len(items)
		}
		if len(items) < min(ps, firstLen) {
			break
		}
	}
	return out, nil
}

// listItems finds the list in an API answer that is either a bare array or an object holding
// the array under one of keys.
func listItems(v any, keys ...string) []any {
	switch t := v.(type) {
	case []any:
		return t
	case map[string]any:
		for _, k := range keys {
			if a, ok := t[k].([]any); ok {
				return a
			}
		}
	}
	return nil
}
