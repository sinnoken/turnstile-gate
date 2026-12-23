// turnstile-gate: a single-binary reverse proxy that puts a Cloudflare Turnstile check in front.
// Pass the check -> get an HMAC-signed cookie -> later requests go straight to the upstream (e.g. DSM).
// IPs that are certainly not human (forged cookie, forged or replayed token) are blocked; a separate listener can serve the list to a router.
package main

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const cookieName = "__gate"

// Settings, read from environment variables by loadConfig (tests set them directly)
var (
	siteKey   string
	secretKey string
	gateKey   []byte   // long random string that signs the cookie
	upstream  *url.URL // e.g. https://192.168.1.10:5001
	listen    string
	// Imported certificate (PEM). HTTPS is enabled when both are set; changed files are reloaded automatically
	certFile, keyFile string
	// Set to 1 only behind Cloudflare; when directly exposed this header can be forged
	trustCF bool
	ttl     time.Duration
	// Path prefixes that skip verification (mobile apps etc.), comma-separated; by default everything is verified
	bypass []string
	// Set to 1 when the upstream uses a self-signed certificate (DSM default)
	insecure bool
	// When connecting to the upstream by IP but its certificate is for a domain (e.g. Let's Encrypt on DSM), set that domain to verify it; UPSTREAM_INSECURE is then ignored
	serverName string
	// Allowed domains, comma-separated; once set, any other Host gets 421, and over HTTPS a handshake with another SNI is aborted
	allowedHosts []string
	// Listen address for the blocklist JSON (internal addresses only); disabled when unset
	blocklistListen string
	logLevel        = new(slog.LevelVar)
)

func loadConfig() error {
	var err error
	if v := os.Getenv("LOG_LEVEL"); v != "" {
		if err := logLevel.UnmarshalText([]byte(v)); err != nil {
			return fmt.Errorf("bad LOG_LEVEL %q", v)
		}
	}
	if siteKey, err = needEnv("TURNSTILE_SITEKEY"); err != nil {
		return err
	}
	if secretKey, err = needEnv("TURNSTILE_SECRET"); err != nil {
		return err
	}
	gk, err := needEnv("GATE_KEY")
	if err != nil {
		return err
	}
	gateKey = []byte(gk)
	up, err := needEnv("UPSTREAM")
	if err != nil {
		return err
	}
	if upstream, err = parseUpstream(up); err != nil {
		return err
	}
	listen = envOr("LISTEN", ":8443")
	certFile, keyFile = certPaths()
	trustCF = os.Getenv("TRUST_CF_HEADER") == "1"
	ttl = time.Duration(envInt("SESSION_HOURS", 12)) * time.Hour
	bypass = splitList(os.Getenv("BYPASS_PREFIXES"))
	insecure = os.Getenv("UPSTREAM_INSECURE") == "1"
	serverName = os.Getenv("UPSTREAM_SERVER_NAME")
	allowedHosts = splitList(os.Getenv("ALLOWED_HOSTS"))
	blocklistListen = os.Getenv("BLOCKLIST_LISTEN")
	return nil
}

func fatal(msg string, err error) {
	slog.Error(msg, "err", err)
	os.Exit(1)
}

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: logLevel})))
	if err := loadConfig(); err != nil {
		fatal("config", err)
	}
	if insecure && serverName != "" {
		slog.Warn("UPSTREAM_SERVER_NAME is set, ignoring UPSTREAM_INSECURE", "server_name", serverName)
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(upstream)
			r.Out.Host = r.In.Host
			// DSM trusts the IP headers sent by the gate; drop any the client sent, so a forged IP cannot bypass DSM's auto block
			for _, h := range []string{"Forwarded", "X-Client-IP", "True-Client-IP", "X-Cluster-Client-IP", "CF-Connecting-IP", "X-Original-Forwarded-For"} {
				r.Out.Header.Del(h)
			}
			ip := clientIP(r.In)
			r.Out.Header.Set("X-Real-IP", ip)
			r.Out.Header.Set("X-Forwarded-For", ip)
			r.Out.Header.Set("X-Forwarded-Proto", "https")
			r.Out.Header.Set("X-Forwarded-Host", r.In.Host)
			stripGateCookie(r.Out)
		},
		Transport: &http.Transport{
			DialContext:         (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout: 10 * time.Second,
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: insecure && serverName == "", ServerName: serverName},
			MaxIdleConnsPerHost: 32,
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, context.Canceled) { // the client went away (closed tab, cancelled long poll)
				slog.Debug("upstream", "err", err, "path", r.URL.Path)
				return
			}
			slog.Error("upstream", "err", err, "path", r.URL.Path)
			w.WriteHeader(http.StatusBadGateway)
		},
	}

	srv := &http.Server{
		Addr:              listen,
		Handler:           newHandler(proxy),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		// Noise such as failed TLS handshakes (including those rejected by strict SNI) only shows at debug
		ErrorLog: log.New(serverLog{}, "", 0),
	}
	go blk.run()

	ln, err := net.Listen("tcp", listen)
	if err != nil {
		fatal("listen", err)
	}
	// With TRUST_CF_HEADER, RemoteAddr is a Cloudflare node, so blocking at the listener is not possible; the handler returns 403 instead
	if !trustCF {
		ln = blockListener{ln, blk}
	}

	var bsrv *http.Server
	if blocklistListen != "" {
		bl, err := net.Listen("tcp", blocklistListen)
		if err != nil {
			fatal("blocklist listen", err)
		}
		bsrv = &http.Server{Handler: http.HandlerFunc(serveBlocklist), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second}
		slog.Info("blocklist", "listen", blocklistListen)
		go func() {
			if err := bsrv.Serve(bl); err != http.ErrServerClosed {
				fatal("blocklist serve", err)
			}
		}()
	}

	// Stopping the container sends SIGTERM. Signal default actions do not terminate PID 1 in a container,
	// so Go would end with exit status 2. Handle it here: let in-flight requests finish, then exit cleanly
	done := make(chan struct{})
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM, os.Interrupt)
		<-sig
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if bsrv != nil {
			bsrv.Shutdown(ctx)
		}
		srv.Shutdown(ctx)
		close(done)
	}()

	if certFile != "" && keyFile != "" {
		cl := &certLoader{}
		if _, err := cl.get(nil); err != nil {
			fatal("load cert", err)
		}
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: strictSNI(cl.get)}
		slog.Info("start", "mode", "https", "listen", listen, "upstream", upstream.String())
		err = srv.ServeTLS(ln, "", "")
	} else {
		slog.Info("start", "mode", "http", "listen", listen, "upstream", upstream.String(), "note", "no cert configured")
		err = srv.Serve(ln)
	}
	if err != http.ErrServerClosed {
		fatal("serve", err)
	}
	<-done
	slog.Info("shutdown")
}

func newHandler(proxy http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /__gate", servePage)
	mux.HandleFunc("GET /__gate/h.woff2", serveFont)
	mux.HandleFunc("POST /__gate/verify", verify)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		st := cookieState(r)
		if st == cookieValid || (hasPrefix(r.URL.Path, bypass) && !hasDotDot(r.URL.Path)) {
			proxy.ServeHTTP(w, r)
			return
		}
		switch st {
		case cookieMalformed:
			if report(r, clientIP(r), "bad_cookie", "", nil) {
				w.Header().Set("Connection", "close")
			}
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		case cookieBadSig, cookieExpired:
			// Usually a rotated GATE_KEY or an expired cookie: clear it and verify again; not an event
			http.SetCookie(w, gateCookie("", -1))
		}
		// Anything but browser navigation (XHR, API) gets 401, so JSON clients never receive HTML
		if r.Method != http.MethodGet || !strings.Contains(r.Header.Get("Accept"), "text/html") {
			http.Error(w, "verification required", http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, "/__gate?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)
		slog.Debug("request", "ip", ip, "method", r.Method, "host", r.Host, "path", r.URL.Path)
		// Keep-alive connections that triggered a block, or TRUST_CF_HEADER (not blocked at the listener)
		if blk.blocked(ip) {
			w.Header().Set("Connection", "close")
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if !allowedHost(r.Host) {
			slog.Debug("misdirected", "ip", ip, "host", r.Host)
			http.Error(w, "misdirected request", http.StatusMisdirectedRequest)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// ---------- certificate: reloaded when the file changes (checked at most once a minute) ----------

type certLoader struct {
	mu      sync.Mutex
	cert    *tls.Certificate
	mod     time.Time
	checked time.Time
}

func (c *certLoader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cert != nil && time.Since(c.checked) < time.Minute {
		return c.cert, nil
	}
	c.checked = time.Now()
	st, err := os.Stat(certFile)
	if err != nil {
		if c.cert != nil {
			return c.cert, nil
		}
		return nil, err
	}
	if c.cert != nil && st.ModTime().Equal(c.mod) {
		return c.cert, nil
	}
	crt, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		if c.cert != nil {
			slog.Error("reload cert failed, keep old", "err", err)
			return c.cert, nil
		}
		return nil, err
	}
	c.cert, c.mod = &crt, st.ModTime()
	slog.Info("certificate loaded")
	return c.cert, nil
}

var errSNI = errors.New("unknown server name")

// Strict SNI: with ALLOWED_HOSTS set, no certificate is sent when the SNI is not listed (including connections by IP, without SNI). Not an event
func strictSNI(get func(*tls.ClientHelloInfo) (*tls.Certificate, error)) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if len(allowedHosts) > 0 && !allowedHost(hi.ServerName) {
			ip := ""
			if hi.Conn != nil {
				ip = addrIP(hi.Conn.RemoteAddr())
			}
			slog.Debug("sni rejected", "ip", ip, "sni", hi.ServerName)
			return nil, errSNI
		}
		return get(hi)
	}
}

// ---------- verification page ----------

var page = template.Must(template.New("p").Parse(`<!doctype html>
<html lang="zh-Hant"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>安全確認</title>
<style>
@font-face{font-family:"Gate Heading";font-weight:800;font-display:swap;src:url(/__gate/h.woff2) format("woff2")}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:16px;font-family:system-ui,"PingFang TC","Microsoft JhengHei","Noto Sans TC",sans-serif;color:#2d3b2a;background:#e3e0eb radial-gradient(#f2f1f6 22%,transparent 23%);background-size:22px 22px}
main{width:100%;max-width:440px;display:flex;flex-direction:column;align-items:center;gap:24px;text-align:center}
p{margin:0}
.eb{font-size:18px;font-weight:700;letter-spacing:.08em;color:#4a7f69}
.s{color:#d75351}.s::before{content:"★"}
h1{margin:0;padding:14px 28px;border:3px solid #382d39;border-radius:20px;box-shadow:5px 5px 0 #382d39;background:#fff;color:#2d3b2a;font:800 36px/1.2 "Gate Heading",system-ui,sans-serif}
.er{width:100%;padding:12px 24px;background:#444;color:#fff;font-size:15px;font-weight:700}
section{width:100%;padding:24px;border:6px solid #64af91;background:#fff;display:flex;flex-direction:column;align-items:center;gap:16px}
#st{font-size:15px;line-height:1.75}
.fn{font-size:12px;line-height:1.6;color:#3b3b3d}
@media(prefers-color-scheme:dark){
body{color:#fff;background:linear-gradient(#7d34b3 1px,transparent 1px),linear-gradient(90deg,#7d34b3 1px,transparent 1px) #6f23a7;background-size:32px 32px}
.eb{color:#0adaca}.s{color:#f997d2}.s::before{content:"☆"}
h1{background:#fdbae6;border-color:#340d50;box-shadow:5px 5px 0 #340d50;color:#340d50}
section{background:#340d50;border-color:#340d50}
.fn{color:#e0d0f0}
}
</style></head><body><main>
<p class="eb"><span class="s" aria-hidden="true"></span> SECURITY CHECK <span class="s" aria-hidden="true"></span></p>
<h1>請完成驗證以繼續！</h1>
{{if .Err}}<p class="er" role="alert">這次沒有確認成功，請再試一次！</p>{{end}}
<section>
<noscript><p>請開啟 JavaScript，才能完成驗證。</p></noscript>
<form id="f" method="post" action="/__gate/verify">
<input type="hidden" name="next" value="{{.Next}}">
<div class="cf-turnstile" data-sitekey="{{.SiteKey}}" data-callback="ok"></div>
</form>
<p id="st">驗證元件載入中…</p>
</section>
<p class="fn">{{if .Err}}一直失敗的話，請關閉廣告封鎖或換個瀏覽器。{{else}}一段時間內不用再驗證。需要啟用 Cookie 與 JavaScript。{{end}}</p>
</main>
<script>
function say(t){document.getElementById("st").textContent=t}
function loaded(){say("確認你不是機器人後，就會自動前往網站。")}
function ok(){say("確認完成！正在前往網站…");document.getElementById("f").submit()}
</script>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js?onload=loaded" defer></script>
</body></html>`))

// Subset containing only the characters of the heading "請完成驗證以繼續！" (Chiron GoRound TC ExtraBold, license in fonts/OFL.txt).
// Regenerate it when the heading changes, e.g. with the text= parameter of Google Fonts css2 or pyftsubset from fonttools
//
//go:embed fonts/gate-heading.woff2
var headingFont []byte

func serveFont(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "font/woff2")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Write(headingFont)
}

func servePage(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	page.Execute(w, map[string]any{
		"SiteKey": siteKey,
		"Next":    safeNext(r.URL.Query().Get("next")),
		"Err":     r.URL.Query().Has("err"),
	})
}

// ---------- verify the token, issue the cookie ----------

// serverLog is the error log of http.Server. Failed TLS handshakes (scanners, strict SNI) are routine noise and go to debug;
// everything else (panics, Accept errors, HTTP/2 errors) goes to error.
type serverLog struct{}

func (serverLog) Write(p []byte) (int, error) {
	s := strings.TrimSpace(string(p))
	if strings.HasPrefix(s, "http: TLS handshake error") {
		slog.Debug(s)
	} else {
		slog.Error(s)
	}
	return len(p), nil
}

func verify(w http.ResponseWriter, r *http.Request) {
	// A Turnstile token is about 2 KB; the form never needs more
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		// A partly read body (user left, connection dropped) must not count as an empty token, or a person could be blocked
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	next := safeNext(r.PostFormValue("next"))
	token := r.PostFormValue("cf-turnstile-response")

	ip := clientIP(r)
	res := siteverify(token, ip, r.Host)
	if !res.ok {
		switch sig := res.signal(); {
		case sig != "":
			if report(r, ip, "verify_fail", sig, res.codes) {
				w.Header().Set("Connection", "close")
			}
		case res.err != nil:
			slog.Error("siteverify", "err", res.err, "ip", ip)
		default:
			slog.Error("siteverify", "errors", res.codes, "ip", ip)
		}
		http.Redirect(w, r, "/__gate?err=1&next="+url.QueryEscape(next), http.StatusSeeOther)
		return
	}

	exp := strconv.FormatInt(time.Now().Add(ttl).Unix(), 10)
	http.SetCookie(w, gateCookie(exp+"."+sign(exp), int(ttl.Seconds())))
	http.Redirect(w, r, next, http.StatusSeeOther)
}

var siteverifyURL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"

// codes holds Cloudflare's error-codes plus the gate's own empty-token and hostname-mismatch; err is a connection or decoding error
type svResult struct {
	ok    bool
	codes []string
	err   error
}

func siteverify(token, ip, host string) svResult {
	if token == "" {
		return svResult{codes: []string{"empty-token"}}
	}
	c := http.Client{Timeout: 8 * time.Second}
	resp, err := c.PostForm(siteverifyURL, url.Values{
		"secret": {secretKey}, "response": {token}, "remoteip": {ip},
	})
	if err != nil {
		return svResult{err: err}
	}
	defer resp.Body.Close()
	var res struct {
		Success  bool     `json:"success"`
		Hostname string   `json:"hostname"`
		Errors   []string `json:"error-codes"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&res); err != nil {
		return svResult{err: err}
	}
	if !res.Success {
		if len(res.Errors) == 0 {
			res.Errors = []string{"unknown"}
		}
		return svResult{codes: res.Errors}
	}
	// The token must have been issued on this domain
	if res.Hostname != "" && normHost(res.Hostname) != normHost(host) {
		return svResult{codes: []string{"hostname-mismatch"}}
	}
	return svResult{ok: true}
}

// strong: block at once; weak: block on the second hit within 10 minutes; "": a gate configuration or Cloudflare problem, not an event
func (s svResult) signal() string {
	if s.ok || s.err != nil {
		return ""
	}
	strong, weak := false, false
	for _, c := range s.codes {
		switch c {
		case "missing-input-secret", "invalid-input-secret", "internal-error":
			return ""
		case "empty-token", "hostname-mismatch", "invalid-input-response", "bad-request":
			strong = true
		case "timeout-or-duplicate":
			weak = true
		}
	}
	switch {
	case strong:
		return "strong"
	case weak:
		return "weak"
	}
	return ""
}

// ---------- cookie ----------

func sign(v string) string {
	m := hmac.New(sha256.New, gateKey)
	m.Write([]byte(v))
	return hex.EncodeToString(m.Sum(nil))
}

func gateCookie(v string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name:     cookieName,
		Value:    v,
		Path:     "/",
		MaxAge:   maxAge,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
}

// Higher means more lenient; with several cookies of the same name the highest wins
type cookieStatus int

const (
	cookieNone cookieStatus = iota
	cookieMalformed
	cookieBadSig
	cookieExpired
	cookieValid
)

func (s cookieStatus) String() string {
	return [...]string{"none", "malformed", "badsig", "expired", "valid"}[s]
}

// If the cookie format ever changes, the old format must map to badsig (cleared, not an event); otherwise everyone would be blocked as malformed
func cookieState(r *http.Request) cookieStatus {
	st := cookieNone
	for _, c := range r.CookiesNamed(cookieName) {
		if c.Value != "" {
			st = max(st, parseCookie(c.Value))
		}
	}
	return st
}

func parseCookie(v string) cookieStatus {
	exp, sig, ok := strings.Cut(v, ".")
	if !ok || len(sig) != 64 {
		return cookieMalformed
	}
	t, err := strconv.ParseInt(exp, 10, 64)
	if err != nil {
		return cookieMalformed
	}
	if _, err := hex.DecodeString(sig); err != nil {
		return cookieMalformed
	}
	if !hmac.Equal([]byte(sig), []byte(sign(exp))) {
		return cookieBadSig
	}
	if time.Now().Unix() >= t {
		return cookieExpired
	}
	return cookieValid
}

// Keeps the gate cookie from reaching the upstream. Works on the raw header: r.Cookies() plus AddCookie would drop or rewrite
// cookies that net/http rejects (JSON, non-ASCII, ...), and all other cookies must be forwarded unchanged
func stripGateCookie(r *http.Request) {
	var keep []string
	for _, h := range r.Header.Values("Cookie") {
		for _, c := range strings.Split(h, ";") {
			c = strings.TrimSpace(c)
			name, _, _ := strings.Cut(c, "=")
			if c != "" && strings.TrimSpace(name) != cookieName {
				keep = append(keep, c)
			}
		}
	}
	r.Header.Del("Cookie")
	if len(keep) > 0 {
		r.Header.Set("Cookie", strings.Join(keep, "; "))
	}
}

// ---------- blocking ----------

const (
	tableMax     = 50000
	weakWindow   = 10 * time.Minute
	strikeWindow = 7 * 24 * time.Hour
	sweepEvery   = 10 * time.Minute
	// RouterOS /tool/fetch output=user reads at most 64512 bytes. The longest entry is an IPv6 prefix
	// (ffff:ffff:ffff:ffff::/64, verify_fail, 6-digit ttl, 3-digit strike): 82 bytes with the comma,
	// so 700 entries are about 57.5 KB; even a 10-digit strike stays within the limit
	blocklistMax = 700
)

type offender struct {
	until    time.Time // end of the block; zero value = not blocked
	strikes  int       // blocks within 7 days
	lastHit  time.Time // last time it was blocked (7-day window)
	failedAt time.Time // last verify_fail (10-minute window)
	event    string    // event of the last block, for the blocklist
}

type blocker struct {
	mu       sync.Mutex
	m        map[string]*offender // key = blockKey
	max      int
	now      func() time.Time
	fullTill time.Time // table full and everything blocked: no rescan before the earliest expiry
}

var blk = newBlocker()

func newBlocker() *blocker {
	return &blocker{m: map[string]*offender{}, max: tableMax, now: time.Now}
}

// Block key: the single address for IPv4, the /64 prefix for IPv6 (a client can use any address in its /64).
// Private, loopback and link-local addresses (including fc00::/7, fe80::/10, ::1 and IPv4-mapped private IPv4) are never blocked; returns false
func blockKey(ip string) (string, bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "", false
	}
	a = a.Unmap()
	if a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return "", false
	}
	if a.Is4() {
		return a.String(), true
	}
	p, _ := a.Prefix(64)
	return p.String(), true
}

func (b *blocker) blocked(ip string) bool {
	k, ok := blockKey(ip)
	if !ok {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	o := b.m[k]
	return o != nil && o.until.After(b.now())
}

// The caller logs the event; returns true when the IP is now blocked
func (b *blocker) hit(ip, event, signal string) bool {
	k, ok := blockKey(ip)
	if !ok {
		return false
	}
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	o := b.m[k]
	if o == nil {
		if len(b.m) >= b.max {
			if now.Before(b.fullTill) {
				return false
			}
			if !b.evict(now) {
				slog.Warn("table full", "ip", k, "entries", len(b.m), "until", b.fullTill)
				return false
			}
		}
		o = &offender{}
		b.m[k] = o
	}
	// Several connections triggering at once must not escalate the block
	if o.until.After(now) {
		return true
	}
	if event == "verify_fail" {
		prev := o.failedAt
		o.failedAt = now
		if signal == "weak" && (prev.IsZero() || now.Sub(prev) > weakWindow) {
			return false
		}
	}
	if !o.lastHit.IsZero() && now.Sub(o.lastHit) > strikeWindow {
		o.strikes = 0
	}
	o.strikes++
	o.lastHit = now
	d := blockFor(o.strikes)
	o.until, o.event = now.Add(d), event
	attrs := []any{"ip", k, "event", event}
	if signal != "" {
		attrs = append(attrs, "signal", signal)
	}
	slog.Warn("blocked", append(attrs, "strike", o.strikes, "duration", d.String())...)
	return true
}

func blockFor(strikes int) time.Duration {
	switch strikes {
	case 1:
		return time.Hour
	case 2:
		return 24 * time.Hour
	}
	return 7 * 24 * time.Hour
}

// Table full: delete the unblocked entry with the oldest lastHit; returns false when all are blocked. The caller holds the lock
func (b *blocker) evict(now time.Time) bool {
	var victim string
	var oldest, soonest time.Time
	for k, o := range b.m {
		if o.until.After(now) {
			if soonest.IsZero() || o.until.Before(soonest) {
				soonest = o.until
			}
			continue
		}
		if victim == "" || o.lastHit.Before(oldest) {
			victim, oldest = k, o.lastHit
		}
	}
	if victim == "" {
		b.fullTill = soonest
		return false
	}
	delete(b.m, victim)
	return true
}

// Deletes entries whose block, strike and verify_fail records have all expired; returns the remaining and the blocked count
func (b *blocker) sweep() (entries, blocked int) {
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	for k, o := range b.m {
		if !o.until.After(now) && now.Sub(o.lastHit) >= strikeWindow && now.Sub(o.failedAt) >= weakWindow {
			delete(b.m, k)
			continue
		}
		if o.until.After(now) {
			blocked++
		}
	}
	return len(b.m), blocked
}

func (b *blocker) run() {
	t := time.NewTicker(sweepEvery)
	for i := 1; ; i++ {
		<-t.C
		n, nb := b.sweep()
		if i%int(time.Hour/sweepEvery) == 0 {
			slog.Info("table", "entries", n, "blocked", nb)
		}
	}
}

type entry struct {
	IP     string `json:"ip"`
	TTL    int    `json:"ttl"`
	Event  string `json:"event"`
	Strike int    `json:"strike"`
}

// Blocked IPv4 addresses and IPv6 /64 prefixes with the seconds left (rounded up)
func (b *blocker) list() []entry {
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	out := []entry{}
	for k, o := range b.m {
		if !o.until.After(now) {
			continue
		}
		left := o.until.Sub(now)
		out = append(out, entry{k, int((left + time.Second - 1) / time.Second), o.event, o.strikes})
	}
	return out
}

// Logs the event and passes it to the block table; returns true when the IP is now blocked
func report(r *http.Request, ip, event, signal string, codes []string) bool {
	ua := r.UserAgent()
	if len(ua) > 256 {
		ua = ua[:256]
	}
	attrs := []any{"event", event}
	if signal != "" {
		attrs = append(attrs, "signal", signal)
	}
	attrs = append(attrs, "ip", ip, "host", r.Host, "ua", ua)
	if codes != nil {
		attrs = append(attrs, "errors", codes)
	}
	slog.Info("event", attrs...)
	return blk.hit(ip, event, signal)
}

type blockListener struct {
	net.Listener
	b *blocker
}

// Closes connections from blocked sources before the TLS handshake
func (l blockListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if ip := addrIP(c.RemoteAddr()); ip != "" && l.b.blocked(ip) {
			slog.Debug("dropped", "ip", ip)
			c.Close()
			continue
		}
		return c, nil
	}
}

func addrIP(a net.Addr) string {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return ""
	}
	return ap.Addr().Unmap().String()
}

func serveBlocklist(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/blocklist.json" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	items := blk.list()
	slices.SortFunc(items, func(a, b entry) int { return cmp.Compare(b.TTL, a.TTL) })
	if len(items) > blocklistMax {
		slog.Warn("blocklist truncated", "items", len(items), "max", blocklistMax)
		items = items[:blocklistMax]
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(struct {
		Generated string  `json:"generated"`
		Items     []entry `json:"items"`
	}{blk.now().UTC().Format(time.RFC3339), items})
}

// ---------- helpers ----------

func clientIP(r *http.Request) string {
	if trustCF {
		if ip := r.Header.Get("CF-Connecting-IP"); ip != "" {
			return ip
		}
	}
	h := r.RemoteAddr
	if i := strings.LastIndex(h, ":"); i > 0 {
		h = h[:i]
	}
	return strings.Trim(h, "[]")
}

// Allows only same-site relative paths, to prevent open redirects.
// http.Redirect runs path.Clean again (/./\x -> /\x), so clean the same way first, check once more and return the cleaned value;
// browsers ignore TAB and newlines in URLs (/<TAB>/x equals //x), so anything with control characters is rejected
func safeNext(n string) string {
	bad := func(s string) bool {
		return !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || strings.HasPrefix(s, "/\\")
	}
	if bad(n) || strings.ContainsFunc(n, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return "/"
	}
	p, q := n, ""
	if i := strings.Index(n, "?"); i >= 0 {
		p, q = n[:i], n[i:]
	}
	c := path.Clean(p)
	if strings.HasSuffix(p, "/") && !strings.HasSuffix(c, "/") {
		c += "/"
	}
	if bad(c) {
		return "/"
	}
	return c + q
}

func hasPrefix(p string, list []string) bool {
	for _, x := range list {
		if strings.HasPrefix(p, x) {
			return true
		}
	}
	return false
}

// ServeMux does not clean encoded .. such as %2e%2e or ..%2f; forwarded as is, the upstream might normalize it to a path outside the prefix
func hasDotDot(p string) bool {
	for _, s := range strings.FieldsFunc(p, func(c rune) bool { return c == '/' || c == '\\' }) {
		if s == ".." {
			return true
		}
	}
	return false
}

// With neither CERT_FILE nor KEY_FILE set, use /cert/fullchain.pem and /cert/privkey.pem if they are mounted
func certPaths() (string, string) {
	c, k := os.Getenv("CERT_FILE"), os.Getenv("KEY_FILE")
	if c != "" || k != "" {
		return c, k
	}
	const dc, dk = "/cert/fullchain.pem", "/cert/privkey.pem"
	if _, err := os.Stat(dc); err != nil {
		return "", ""
	}
	if _, err := os.Stat(dk); err != nil {
		return "", ""
	}
	return dc, dk
}

// No check when ALLOWED_HOSTS is unset (shared by Host and SNI)
func allowedHost(h string) bool {
	if len(allowedHosts) == 0 {
		return true
	}
	h = normHost(h)
	for _, a := range allowedHosts {
		if h == normHost(a) {
			return true
		}
	}
	return false
}

// Strips the port and the trailing dot (ninja.example.me. is valid) and lowercases
func normHost(h string) string {
	return strings.ToLower(strings.TrimSuffix(stripPort(h), "."))
}

func stripPort(h string) string {
	if i := strings.LastIndex(h, ":"); i > 0 && !strings.Contains(h[i:], "]") {
		return h[:i]
	}
	return h
}

func splitList(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func needEnv(k string) (string, error) {
	v := os.Getenv(k)
	if v == "" {
		return "", fmt.Errorf("missing env %s", k)
	}
	return v, nil
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func envInt(k string, d int) int {
	if n, err := strconv.Atoi(os.Getenv(k)); err == nil && n > 0 {
		return n
	}
	return d
}

func parseUpstream(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("bad UPSTREAM %q", s)
	}
	return u, nil
}
