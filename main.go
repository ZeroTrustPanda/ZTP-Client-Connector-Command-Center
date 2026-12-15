// ZTP Client Connector Command Center is a single self-contained program that reports on a
// Zscaler Client Connector estate through the Client Connector API on Zscaler OneAPI.
//
//	ztp-client-connector-command-center              start the app and open the browser
//	ztp-client-connector-command-center --demo       synthetic tenant with a rollout in progress
//	ztp-client-connector-command-center --pull-once  one headless pull (for cron or Task Scheduler)
//
// It is an independent project by ZeroTrustPanda and not an official Zscaler product.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	appName     = "ZTP Client Connector Command Center"
	appID       = "ztp-client-connector-command-center"
	appVersion  = "4.1.0"
	defaultPort = 8765
	tokenHeader = "X-Command-Center-Token"
	csvPrefix   = "ztp-client-connector" // start of every downloaded file name
)

//go:embed web
var webFS embed.FS

// server is the local web server behind the UI. It only ever listens on this computer.
type server struct {
	t     *Tracker
	token string // proves a request came from the page this process served
	hosts []string
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		log.Printf("encode response: %v", err)
		code, b = http.StatusInternalServerError, []byte(`{"ok":false,"error":"Could not encode the response."}`)
	}
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_, _ = w.Write(b) // a failed write means the browser went away
}

func errJSON(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"ok": false, "error": msg})
}

func sendCSV(w http.ResponseWriter, b []byte, prefix string) {
	name := prefix + "-" + time.Now().Format("20060102-1504") + ".csv"
	h := w.Header()
	h.Set("Content-Type", "text/csv; charset=utf-8")
	h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	h.Set("Cache-Control", "no-store")
	_, _ = w.Write(b)
}

// ServeHTTP checks every request before routing it: the Host header must name this computer
// (which blocks DNS rebinding), and anything that changes state must carry the request token.
func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	host := r.Host
	if hh, _, err := net.SplitHostPort(host); err == nil {
		host = hh
	}
	if !slices.Contains(s.hosts, strings.ToLower(strings.Trim(host, "[]"))) {
		http.Error(w, "Forbidden host", http.StatusForbidden)
		return
	}
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("panic on %s: %v\n%s", r.URL.Path, rec, debug.Stack())
			errJSON(w, http.StatusInternalServerError, "Something went wrong. The details are in the console window.")
		}
	}()
	switch r.Method {
	case http.MethodPost:
		if subtle.ConstantTimeCompare([]byte(r.Header.Get(tokenHeader)), []byte(s.token)) != 1 {
			errJSON(w, http.StatusForbidden, "Missing or invalid request token. Reload the page.")
			return
		}
		s.post(w, r)
	case http.MethodGet, http.MethodHead:
		s.get(w, r)
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func qmap(r *http.Request) map[string]string {
	m := map[string]string{}
	for k, v := range r.URL.Query() {
		if len(v) > 0 {
			m[k] = v[len(v)-1]
		}
	}
	return m
}

// ---------------------------------------------------------------- GET

func (s *server) get(w http.ResponseWriter, r *http.Request) {
	t, q := s.t, qmap(r)
	switch r.URL.Path {
	case "/", "/index.html":
		s.serveIndex(w)
	case "/api/status":
		writeJSON(w, http.StatusOK, s.status())
	case "/api/settings":
		writeJSON(w, http.StatusOK, s.settings())
	case "/api/options":
		writeJSON(w, http.StatusOK, s.options())
	case "/api/summary":
		writeJSON(w, http.StatusOK, t.Summary(q["os"], q["policy"]))
	case "/api/trend":
		writeJSON(w, http.StatusOK, t.Trend(q["os"], q["policy"]))
	case "/api/targets":
		writeJSON(w, http.StatusOK, t.Targets())
	case "/api/version_trend":
		writeJSON(w, http.StatusOK, t.VersionTrend(q["os"], q["policy"]))
	case "/api/attention":
		writeJSON(w, http.StatusOK, t.Attention(q["os"], q["policy"]))
	case "/api/distribution":
		writeJSON(w, http.StatusOK, t.Distribution(q["policy"]))
	case "/api/os_report":
		writeJSON(w, http.StatusOK, t.OSReport(q["os"], q["policy"]))
	case "/api/device":
		d, ok := t.DeviceDetail(q["udid"])
		if !ok {
			errJSON(w, http.StatusNotFound, "device not found")
			return
		}
		writeJSON(w, http.StatusOK, d)
	case "/api/devices":
		devs, _, snap := t.DeviceList(q)
		page, off, lim := pageOf(devs, q)
		var asOf *int64
		if snap != nil {
			asOf = i64p(snap.TakenAt)
		}
		writeJSON(w, http.StatusOK, map[string]any{"total": len(devs), "offset": off, "limit": lim, "as_of": asOf, "rows": page})
	case "/api/estate":
		rows, sum := t.EstateList(q)
		sum["rows"], sum["offset"], sum["limit"] = pageOf(rows, q)
		sum["total"] = len(rows)
		writeJSON(w, http.StatusOK, sum)
	case "/api/posture":
		rep := t.PostureReport(q, q["rows"] == "1")
		if rows, ok := rep["rows"].([]PostureRow); ok {
			rep["rows"], rep["offset"], rep["limit"] = pageOf(rows, q)
			rep["total"] = len(rows)
		}
		writeJSON(w, http.StatusOK, rep)
	case "/api/disables":
		rep := t.DisableReport(q, q["rows"] == "1")
		if rows, ok := rep["rows"].([]DisableRow); ok {
			rep["rows"], rep["offset"], rep["limit"] = pageOf(rows, q)
			rep["total"] = len(rows)
		}
		writeJSON(w, http.StatusOK, rep)
	case "/api/cleanup":
		rows, info := t.CleanupCandidates(q)
		info["rows"] = rows[:min(len(rows), maxCandidateRows)]
		writeJSON(w, http.StatusOK, info)
	case "/api/overview.csv":
		sendCSV(w, t.OverviewCSV(q), csvPrefix+"-overview")
	case "/api/attention.csv":
		sendCSV(w, t.AttentionCSV(q), csvPrefix+"-needs-attention")
	case "/api/versions.csv":
		sendCSV(w, t.VersionsCSV(q), csvPrefix+"-versions")
	case "/api/devices.csv":
		devs, _, _ := t.DeviceList(q)
		sendCSV(w, estateCSV(devs), csvPrefix+"-devices")
	case "/api/estate.csv":
		rows, _ := t.EstateList(q)
		sendCSV(w, estateCSV(rows), csvPrefix+"-estate")
	case "/api/estate_raw.csv":
		sendCSV(w, t.RawCSV(), csvPrefix+"-raw-records-not-deduped")
	case "/api/os_report.csv":
		sendCSV(w, t.OSReportCSV(q), csvPrefix+"-os-report")
	case "/api/posture.csv":
		sendCSV(w, t.PostureCSV(q), csvPrefix+"-posture")
	case "/api/disables.csv":
		sendCSV(w, t.DisablesCSV(q), csvPrefix+"-who-disabled")
	case "/api/cleanup.csv":
		sendCSV(w, t.CleanupCSV(q), csvPrefix+"-cleanup-candidates")
	case "/api/cleanup_log.csv":
		at, _ := strconv.ParseInt(q["at"], 10, 64)
		b, ok := t.CleanupLogCSV(at)
		if !ok {
			errJSON(w, http.StatusNotFound, "removal run not found")
			return
		}
		sendCSV(w, b, csvPrefix+"-soft-remove-log")
	default:
		errJSON(w, http.StatusNotFound, "not found")
	}
}

// serveIndex sends the page with this launch's request token and a fresh script nonce. The
// policy lets only the page's own script run, so markup that reached the page by mistake cannot.
func (s *server) serveIndex(w http.ResponseWriter) {
	b, err := webFS.ReadFile("web/index.html")
	if err != nil {
		http.Error(w, "page not found", http.StatusInternalServerError)
		return
	}
	nonce := randomToken(16)
	b = bytes.ReplaceAll(b, []byte("__CSRF_TOKEN__"), []byte(s.token))
	b = bytes.ReplaceAll(b, []byte("__CSP_NONCE__"), []byte(nonce))
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "+
		"script-src 'nonce-"+nonce+"'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	_, _ = w.Write(b)
}

func (s *server) status() map[string]any {
	t := s.t
	cfg := t.cfg.Effective()
	var next *int64
	if n := t.nextPull.Load(); n > 0 {
		next = i64p(n)
	}
	prog := t.getProgress()
	return map[string]any{
		"app": appID, "app_version": appVersion, "demo": t.demo, "configured": t.demo || cfg.Configured(),
		"pulling": t.pulling.Load(), "progress": prog.Message, "pull": prog,
		"last": t.store.LastSnapshot(false).meta(), "last_ok": t.store.LastSnapshot(true).meta(),
		"next_pull_at": next, "interval_minutes": cfg.IntervalMinutes, "stale_days": cfg.StaleDays,
		"grace_days": cfg.GraceDays, "snapshots": t.store.SnapshotCount(), "server_time": nowTS(),
		"tenant": tenantLabel(cfg), "data_dir": t.dataDir, "setup_done": cfg.SetupDone, "tour_done": cfg.TourDone,
		"locked": !t.demo && t.cfg.Locked(), "legacy_secret": !t.demo && t.cfg.LegacySecret(),
	}
}

// settings returns the saved settings. The client secret itself is never sent to the page.
func (s *server) settings() map[string]any {
	cfg := s.t.cfg.Effective()
	tok, api := cfg.Endpoints()
	fromEnv := map[string]bool{}
	for k, e := range envMap {
		fromEnv[k] = os.Getenv(e) != ""
	}
	return map[string]any{
		"vanity_domain": cfg.VanityDomain, "client_id": cfg.ClientID, "cloud": cfg.Cloud,
		"token_url": cfg.TokenURL, "api_base": cfg.APIBase, "ca_bundle": cfg.CABundle,
		"page_size": cfg.PageSize, "interval_minutes": cfg.IntervalMinutes, "stale_days": cfg.StaleDays,
		"grace_days": cfg.GraceDays, "client_secret_set": cfg.ClientSecret != "" || s.t.cfg.SecretStored(), "from_env": fromEnv,
		"password_set": s.t.cfg.vault.Exists(), "unlocked": s.t.cfg.vault.Unlocked(), "legacy_secret": s.t.cfg.LegacySecret(),
		"password_from_env": os.Getenv(passwordEnv) != "", "password_min": vaultMinPass,
		"resolved_token_url": tok, "resolved_api_base": api, "stale_choices": staleChoices, "demo": s.t.demo,
	}
}

// options lists the OS and app profile values for the filter bar.
func (s *server) options() map[string]any {
	rows, _ := s.t.store.CurrentDevices()
	seenOS, seenPolicy := map[string]bool{}, map[string]bool{}
	for i := range rows {
		seenOS[rows[i].OS] = true
		seenPolicy[rows[i].Policy] = true
	}
	oses := []string{}
	for _, o := range allOS() {
		if seenOS[o] {
			oses = append(oses, o)
		}
	}
	policies := make([]string, 0, len(seenPolicy))
	for p := range seenPolicy {
		policies = append(policies, p)
	}
	slices.Sort(policies)
	// The advisory catalog is fixed for a release, so it rides along here once instead of
	// the page asking for the whole OS report just to label CVE chips.
	return map[string]any{"os": oses, "policies": policies, "advisories": zccAdvisories}
}

// ---------------------------------------------------------------- POST

// jsonBody is a decoded request body with lenient typed access: the page sends numbers
// from form fields, so a number may arrive as a string.
type jsonBody map[string]any

func (b jsonBody) has(k string) bool { _, ok := b[k]; return ok }

func (b jsonBody) str(k string) string {
	if v, ok := b[k]; ok && v != nil {
		return strings.TrimSpace(fmt.Sprint(v))
	}
	return ""
}

func (b jsonBody) num(k string) (float64, bool) {
	switch v := b[k].(type) {
	case float64:
		return v, true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		return f, err == nil
	}
	return 0, false
}

func (s *server) post(w http.ResponseWriter, r *http.Request) {
	t := s.t
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		errJSON(w, http.StatusBadRequest, "could not read body")
		return
	}
	body := jsonBody{}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &body); err != nil {
			errJSON(w, http.StatusBadRequest, "invalid JSON")
			return
		}
	}
	switch r.URL.Path {
	case "/api/pull":
		writeJSON(w, http.StatusOK, t.PullAsync())
	case "/api/cleanup/remove":
		s.removeDevices(w, r, body)
	case "/api/refresh_download":
		which := body.str("which")
		if which != "service_status" && which != "disable_reasons" {
			errJSON(w, http.StatusBadRequest, "which must be service_status or disable_reasons")
			return
		}
		writeJSON(w, http.StatusOK, t.RefreshDownloads(r.Context(), which))
	case "/api/targets":
		c, err := t.store.SetTarget(body.str("os"), body.str("version"))
		if err != nil {
			errJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "targets": c.Targets})
	case "/api/settings":
		s.saveSettings(w, body)
	case "/api/unlock":
		s.unlock(w, body)
	case "/api/password":
		s.setPassword(w, body)
	case "/api/test":
		s.testConnection(w, r, body)
	default:
		errJSON(w, http.StatusNotFound, "not found")
	}
}

// removeDevices is the only handler that changes anything in the tenant. The page asks the
// admin to type the number of devices; the server checks the count and that every device is
// still a cleanup candidate before anything is sent.
func (s *server) removeDevices(w http.ResponseWriter, r *http.Request, body jsonBody) {
	if body.str("confirm") != "REMOVE" {
		errJSON(w, http.StatusBadRequest, "Confirmation missing.")
		return
	}
	var ids []string
	if l, ok := body["udids"].([]any); ok {
		for _, v := range l {
			if id, ok := v.(string); ok && id != "" {
				ids = append(ids, id)
			}
		}
	}
	if n, ok := body.num("count"); !ok || int(n) != len(ids) {
		errJSON(w, http.StatusBadRequest, "The confirmed count doesn't match the selected devices.")
		return
	}
	// The run uses the program's context, not the request's: closing the browser tab must not
	// stop a removal halfway through its batches.
	writeJSON(w, http.StatusOK, s.t.SoftRemove(s.t.ctx, ids))
}

// secretNeeded reports whether a change would send the saved client secret to a different
// sign-in host. That needs the secret typed again, so nothing that can reach this API
// (another program on this computer, or script in the page) can redirect a saved secret.
func secretNeeded(cur, next Config, body jsonBody) bool {
	fromEnv := os.Getenv(envMap["client_secret"]) != ""
	saved := cur.ClientSecret != "" || cur.SecretSaved // SecretSaved: in the vault, even while locked
	return saved && !fromEnv && body.str("client_secret") == "" && cur.tokenHost() != next.tokenHost()
}

// openVault makes the vault ready to take a new client secret: already open, or created now
// with the password given (or the one in the environment).
func (s *server) openVault(password string) error {
	v := s.t.cfg.vault
	switch {
	case v.Unlocked():
		return nil
	case v.Exists():
		return errVaultLocked
	}
	if env := os.Getenv(passwordEnv); env != "" {
		password = env
	}
	if password == "" {
		return errors.New("Choose a password to protect the client secret. It is asked for when the program starts.")
	}
	return v.Create(password)
}

// unlock opens the vault after a restart, so pulls can sign in again.
func (s *server) unlock(w http.ResponseWriter, body jsonBody) {
	t := s.t
	if err := t.cfg.vault.Unlock(body.str("password")); err != nil {
		errJSON(w, http.StatusForbidden, err.Error())
		return
	}
	if err := t.cfg.Protect(); err != nil {
		errJSON(w, http.StatusInternalServerError, "Could not save settings: "+err.Error())
		return
	}
	t.Wake()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// setPassword creates the password (which also encrypts a secret left readable by an earlier
// version), or changes it when "current" is given.
func (s *server) setPassword(w http.ResponseWriter, body jsonBody) {
	t := s.t
	if t.demo {
		errJSON(w, http.StatusBadRequest, "Demo mode saves nothing, so there is no password to set.")
		return
	}
	v := t.cfg.vault
	var err error
	switch {
	case os.Getenv(passwordEnv) != "":
		err = errors.New("The password is set by " + passwordEnv + ". Change it there, then start once with --reset-secret and enter the client secret again.")
	case v.Exists():
		err = v.ChangePassword(body.str("current"), body.str("new"))
	default:
		err = v.Create(body.str("new"))
	}
	if err == nil {
		err = t.cfg.Protect()
	}
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, errVaultPassword) {
			code = http.StatusForbidden
		}
		errJSON(w, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

const secretNeededMsg = "The sign-in address changed. Enter the client secret again to confirm it."

func (s *server) saveSettings(w http.ResponseWriter, body jsonBody) {
	t := s.t
	if t.demo {
		for _, k := range []string{"client_id", "client_secret", "vanity_domain"} {
			if body.str(k) != "" {
				errJSON(w, http.StatusBadRequest, "Credentials can't be changed in demo mode.")
				return
			}
		}
	}
	iv, hasIv := body.num("interval_minutes")
	sd, hasSd := body.num("stale_days")
	g, hasG := body.num("grace_days")
	ps, hasPs := body.num("page_size")
	cd, hasCd := body.num("cleanup_days")
	switch {
	case hasIv && iv != 0 && (iv < 15 || iv > 1440):
		errJSON(w, http.StatusBadRequest, "Pull interval must be 0 (off) or 15 to 1440 minutes.")
		return
	case hasSd && !slices.Contains(staleChoices, int(sd)):
		errJSON(w, http.StatusBadRequest, fmt.Sprintf("Stale cutoff must be one of %v.", staleChoices))
		return
	case hasG && (g < 0 || g > 90):
		errJSON(w, http.StatusBadRequest, "Grace period must be 0 to 90 days.")
		return
	case hasCd && !slices.Contains(cleanupChoices, int(cd)):
		errJSON(w, http.StatusBadRequest, fmt.Sprintf("Cleanup age must be one of %v days.", cleanupChoices))
		return
	}
	apply := func(c *Config) {
		set := func(k string, dst *string) {
			if body.has(k) {
				*dst = body.str(k)
			}
		}
		if !t.demo {
			set("vanity_domain", &c.VanityDomain)
			set("client_id", &c.ClientID)
			set("cloud", &c.Cloud)
			set("token_url", &c.TokenURL)
			set("api_base", &c.APIBase)
			set("ca_bundle", &c.CABundle)
			if v := body.str("client_secret"); v != "" {
				c.ClientSecret = v
			}
		}
		if hasIv {
			c.IntervalMinutes = int(iv)
		}
		if hasSd {
			c.StaleDays = int(sd)
		}
		if hasG {
			c.GraceDays = g
		}
		if hasCd {
			c.CleanupDays = int(cd)
		}
		if hasPs {
			c.PageSize = min(max(int(ps), 1), maxPageSize)
		}
		if v, ok := body["setup_done"].(bool); ok {
			c.SetupDone = v
		}
		if v, ok := body["tour_done"].(bool); ok {
			c.TourDone = v
		}
	}
	cur := t.cfg.Effective()
	next := cur
	apply(&next)
	if err := next.Validate(); err != nil {
		errJSON(w, http.StatusBadRequest, err.Error())
		return
	}
	if secretNeeded(cur, next, body) {
		errJSON(w, http.StatusBadRequest, secretNeededMsg)
		return
	}
	if !t.demo && body.str("client_secret") != "" && os.Getenv(envMap["client_secret"]) == "" {
		if err := s.openVault(body.str("secret_password")); err != nil {
			code := http.StatusBadRequest
			if errors.Is(err, errVaultLocked) {
				code = http.StatusLocked
			}
			errJSON(w, code, err.Error())
			return
		}
	}
	if err := t.cfg.Update(apply); err != nil {
		errJSON(w, http.StatusInternalServerError, "Could not save settings: "+err.Error())
		return
	}
	t.Wake()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// testConnection signs in with the settings in the request (falling back to the saved ones)
// and reports which parts of the API the client can read. Nothing is saved.
func (s *server) testConnection(w http.ResponseWriter, r *http.Request, body jsonBody) {
	t := s.t
	if t.demo {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Demo mode: no API call made."})
		return
	}
	cur := t.cfg.Effective()
	cfg := cur
	for k, dst := range map[string]*string{"vanity_domain": &cfg.VanityDomain, "client_id": &cfg.ClientID,
		"client_secret": &cfg.ClientSecret, "cloud": &cfg.Cloud, "token_url": &cfg.TokenURL,
		"api_base": &cfg.APIBase, "ca_bundle": &cfg.CABundle} {
		if v := body.str(k); v != "" {
			*dst = v
		}
	}
	if err := cfg.Validate(); err != nil {
		errJSON(w, http.StatusBadRequest, err.Error())
		return
	}
	if secretNeeded(cur, cfg, body) {
		errJSON(w, http.StatusBadRequest, secretNeededMsg)
		return
	}
	c, err := NewOneAPIClient(cfg)
	if err != nil {
		errJSON(w, http.StatusBadGateway, err.Error())
		return
	}
	ctx := r.Context()
	t0 := time.Now()
	if _, err := c.Token(ctx); err != nil {
		errJSON(w, http.StatusBadGateway, err.Error())
		return
	}
	sample, err := c.FetchDevices(ctx, 1, 1, nil)
	if err != nil {
		errJSON(w, http.StatusBadGateway, err.Error())
		return
	}
	got := "no devices returned"
	if len(sample) > 0 {
		got = "returned a device"
	}
	// App profiles (posture) are a separate permission: report it, but don't fail on it.
	tok, api := cfg.Endpoints()
	perm := map[string]any{"devices": true}
	_, perr := c.getJSON(ctx, api+appProfilesPath+"?page=1&pageSize=1&deviceType=3")
	perm["app_profiles"] = perr == nil
	if perr != nil {
		perm["app_profiles_error"] = perr.Error()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "token_url": tok, "api_base": api, "permissions": perm,
		"message": fmt.Sprintf("Signed in, and the device list answered in %.1fs (%s).", time.Since(t0).Seconds(), got)})
}

// ---------------------------------------------------------------- main

func tenantLabel(c Config) string {
	if v := c.vanity(); v != "" {
		return v
	}
	return c.tokenHost()
}

func randomToken(n int) string {
	b := make([]byte, n)
	rand.Read(b) // crypto/rand.Read never fails
	return base64.RawURLEncoding.EncodeToString(b)
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Start(); err != nil {
		log.Printf("Open %s in your browser.", url)
		return
	}
	go func() { _ = cmd.Wait() }() // reap the helper process
}

// pauseOnWindows keeps the console window open after an error, so a double-clicked program
// doesn't vanish before the message can be read.
func pauseOnWindows() {
	if runtime.GOOS == "windows" {
		fmt.Println("\nPress Enter to close this window.")
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	}
}

func defaultDataDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "command-center-data"
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	dir := filepath.Dir(exe)
	// Keep using the folder an earlier version created, so history carries over.
	if fi, err := os.Stat(filepath.Join(dir, "zcc-tracker-data")); err == nil && fi.IsDir() {
		return filepath.Join(dir, "zcc-tracker-data")
	}
	return filepath.Join(dir, "command-center-data")
}

func main() { os.Exit(run()) }

func run() int {
	port := flag.Int("port", defaultPort, "port to listen on (this computer only)")
	dataDir := flag.String("data-dir", defaultDataDir(), "folder for settings and history")
	demo := flag.Bool("demo", false, "run against a synthetic tenant (nothing is saved)")
	pullOnce := flag.Bool("pull-once", false, "pull once, save a snapshot and exit")
	noBrowser := flag.Bool("no-browser", false, "don't open the browser")
	noSched := flag.Bool("no-scheduler", false, "disable scheduled pulls in this process")
	resetSecret := flag.Bool("reset-secret", false, "forget the saved client secret and its password, then exit")
	showVer := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	log.SetFlags(log.Ldate | log.Ltime)

	if *showVer {
		fmt.Println(appName, appVersion)
		return 0
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	url := fmt.Sprintf("http://127.0.0.1:%d/", *port)
	open := func() {
		if !*noBrowser {
			openBrowser(url)
		}
	}

	// A copy already answering on this port? Just open it.
	if !*pullOnce && isCommandCenter(url) {
		log.Printf("%s is already running at %s. Opening it.", appName, url)
		open()
		return 0
	}

	token := randomToken(24)
	if !*demo {
		if err := os.MkdirAll(*dataDir, 0o700); err != nil {
			return fatal("Could not open data folder %s: %v", *dataDir, err)
		}
		me := instanceInfo{App: appID, PID: os.Getpid(), Port: *port, Token: token, Started: nowTS()}
		if *pullOnce {
			me.Port = 0
		}
		release, owner, err := acquireLock(*dataDir, me)
		if err != nil {
			return fatal("Could not lock data folder %s: %v", *dataDir, err)
		}
		if owner != nil {
			return handOff(ctx, *owner, *pullOnce, *noBrowser)
		}
		defer release()
	}

	t, err := NewTracker(ctx, *dataDir, *demo)
	if err != nil {
		return fatal("Could not open data folder %s: %v", *dataDir, err)
	}
	if *resetSecret {
		if err := t.cfg.ForgetSecret(); err != nil {
			return fatal("Could not remove the saved secret: %v", err)
		}
		log.Printf("The saved client secret and its password are gone. Start again and enter the client secret in Settings.")
		return 0
	}
	if *pullOnce {
		return printResult(t.Pull(ctx))
	}

	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(*port)))
	if err != nil {
		return fatal("Could not listen on port %d: %v\nTry another port, for example: --port 8780", *port, err)
	}
	if !*noSched {
		go t.SchedulerLoop(ctx)
	}
	mode := ""
	if *demo {
		mode = " [DEMO]"
	}
	log.Printf("%s %s%s running at %s", appName, appVersion, mode, url)
	if !*demo {
		log.Printf("Data folder: %s", *dataDir)
	}
	log.Printf("Leave this window open while you use it. Close it or press Ctrl+C to stop.")
	if !*noBrowser {
		go func() {
			if sleepCtx(ctx, 400*time.Millisecond) == nil {
				openBrowser(url)
			}
		}()
	}
	srv := &http.Server{
		Handler:           &server{t: t, token: token, hosts: []string{"127.0.0.1", "localhost", "::1"}},
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
	}()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fatal("Server stopped: %v", err)
	}
	t.waitIdle()
	log.Printf("Stopped.")
	return 0
}

// handOff deals with a data folder that another running copy owns: a normal start opens
// that copy in the browser, and a headless pull asks it to do the pull.
func handOff(ctx context.Context, owner instanceInfo, pullOnce, noBrowser bool) int {
	if !pullOnce {
		log.Printf("%s is already running with this data folder at %s. Opening it.", appName, owner.url())
		if !noBrowser {
			openBrowser(owner.url())
		}
		return 0
	}
	if owner.Port == 0 {
		log.Printf("Another headless pull is already running on this data folder.")
		return 1
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Hour)
	defer cancel()
	res, err := delegatePull(ctx, owner)
	if err != nil {
		log.Printf("Could not hand the pull to the running copy at %s: %v", owner.url(), err)
		return 1
	}
	return printResult(res)
}

func printResult(res IngestResult) int {
	b, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		log.Printf("encode result: %v", err)
		return 1
	}
	fmt.Println(string(b))
	if !res.OK {
		return 1
	}
	return 0
}

func fatal(format string, a ...any) int {
	log.Printf(format, a...)
	pauseOnWindows()
	return 1
}
