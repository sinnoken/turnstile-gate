package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.DiscardHandler))
	os.Exit(m.Run())
}

// Installs a clean block table; the returned pointer controls the time
func freshBlocker(t *testing.T) *time.Time {
	t.Helper()
	old := blk
	t.Cleanup(func() { blk = old })
	now := time.Date(2026, 10, 31, 9, 0, 0, 0, time.UTC)
	blk = newBlocker()
	blk.now = func() time.Time { return now }
	return &now
}

func TestSafeNext(t *testing.T) {
	cases := []struct{ in, want string }{
		{"/", "/"},
		{"/webman/index.cgi?a=1", "/webman/index.cgi?a=1"},
		{"/dir/", "/dir/"},
		{"/a/b/../c?x=1", "/a/c?x=1"},
		{"//evil.com", "/"},
		{`/\evil.com`, "/"},
		{`/./\evil.com`, "/"},
		{`/../\evil.com`, "/"},
		{`/a/../\evil.com`, "/"},
		{"/\t/evil.com", "/"},
		{"/\n/evil.com", "/"},
		{"/\r/evil.com", "/"},
		{"https://evil.com", "/"},
		{"evil.com", "/"},
		{"", "/"},
	}
	for _, c := range cases {
		got := safeNext(c.in)
		if got != c.want {
			t.Errorf("safeNext(%q) = %q, want %q", c.in, got, c.want)
		}
		// http.Redirect cleans the path once more; the Location actually written must not become protocol-relative either
		rec := httptest.NewRecorder()
		http.Redirect(rec, httptest.NewRequest("POST", "/__gate/verify", nil), got, http.StatusSeeOther)
		if loc := rec.Header().Get("Location"); strings.HasPrefix(loc, "//") || strings.HasPrefix(loc, `/\`) {
			t.Errorf("safeNext(%q): Location %q", c.in, loc)
		}
	}
}

func TestHasDotDot(t *testing.T) {
	cases := map[string]bool{
		"/webdav/../x":     true,
		`/webdav/a/..\x`:   true,
		"/webdav/..hidden": false,
		"/webdav/a..b/":    false,
		"/webdav/":         false,
	}
	for in, want := range cases {
		if got := hasDotDot(in); got != want {
			t.Errorf("hasDotDot(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestAllowedHost(t *testing.T) {
	defer func(old []string) { allowedHosts = old }(allowedHosts)

	allowedHosts = nil
	if !allowedHost("anything.example:1234") {
		t.Error("empty list should allow any host")
	}

	allowedHosts = []string{"ninja.example.me"}
	cases := map[string]bool{
		"ninja.example.me":       true,
		"NINJA.example.me:8443":  true,
		"ninja.example.me.":      true,
		"Ninja.Example.Me.:8443": true,
		"ninja.example.me..":     false,
		"[::1]:8443":             false,
		"[::1]":                  false,
		"other.example.me":       false,
		"192.168.1.1":            false,
		"":                       false,
	}
	for in, want := range cases {
		if got := allowedHost(in); got != want {
			t.Errorf("allowedHost(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestCookieState(t *testing.T) {
	defer func(old []byte) { gateKey = old }(gateKey)
	gateKey = []byte("test-key")

	future := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
	past := strconv.FormatInt(time.Now().Add(-time.Hour).Unix(), 10)
	good := future + "." + sign(future)
	gateKey = []byte("other-key")
	otherKey := future + "." + sign(future)
	gateKey = []byte("test-key")
	flip := byte('0')
	if good[len(good)-1] == '0' {
		flip = '1'
	}
	tampered := good[:len(good)-1] + string(flip)
	expired := past + "." + sign(past)
	malformed := "garbage"

	cases := []struct {
		name string
		vals []string
		want cookieStatus
	}{
		{"none", nil, cookieNone},
		{"valid", []string{good}, cookieValid},
		{"expired", []string{expired}, cookieExpired},
		{"tampered sig", []string{tampered}, cookieBadSig},
		{"tampered exp", []string{future + "1." + sign(future)}, cookieBadSig},
		{"other key", []string{otherKey}, cookieBadSig},
		{"uppercase hex", []string{future + "." + strings.ToUpper(sign(future))}, cookieBadSig},
		{"no dot", []string{future + sign(future)}, cookieMalformed},
		{"non-numeric", []string{"abc." + sign("abc")}, cookieMalformed},
		{"short sig", []string{future + ".abcd"}, cookieMalformed},
		{"non-hex sig", []string{future + "." + strings.Repeat("z", 64)}, cookieMalformed},
		{"empty value ignored", []string{""}, cookieNone},
		{"malformed+valid", []string{malformed, good}, cookieValid},
		{"badsig+valid", []string{otherKey, good}, cookieValid},
		{"malformed+badsig", []string{malformed, otherKey}, cookieBadSig},
		{"malformed+expired", []string{expired, malformed}, cookieExpired},
		{"all malformed", []string{malformed, "x.y"}, cookieMalformed},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		for _, v := range c.vals {
			r.AddCookie(&http.Cookie{Name: cookieName, Value: v})
		}
		r.AddCookie(&http.Cookie{Name: "other", Value: "garbage"})
		if got := cookieState(r); got != c.want {
			t.Errorf("%s: cookieState = %v, want %v", c.name, got, c.want)
		}
	}
}

func postVerify(body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/__gate/verify", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.RemoteAddr = "203.0.113.5:1234"
	r.Host = "example.com"
	rec := httptest.NewRecorder()
	verify(rec, r)
	return rec
}

// Over the limit: 413 before siteverify is called (no connection)
func TestVerifyBodyLimit(t *testing.T) {
	freshBlocker(t)
	rec := postVerify("next=/&cf-turnstile-response=" + strings.Repeat("a", 9000))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("status %d, want 413", rec.Code)
	}
	if rec.Header().Get("Set-Cookie") != "" {
		t.Error("cookie set")
	}
	if blk.blocked("203.0.113.5") {
		t.Error("blocked on oversized body")
	}
}

// Without a token siteverify makes no connection; redirect back to the verification page, as a strong signal
func TestVerifyNoToken(t *testing.T) {
	freshBlocker(t)
	rec := postVerify("next=/x")
	want := "/__gate?err=1&next=" + url.QueryEscape("/x")
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != want {
		t.Errorf("got %d %q, want 303 %q", rec.Code, rec.Header().Get("Location"), want)
	}
	if rec.Header().Get("Set-Cookie") != "" {
		t.Error("cookie set without verification")
	}
	if !blk.blocked("203.0.113.5") {
		t.Error("empty token not blocked")
	}
}

// Any website can make a visitor's browser submit a form here, so a submission from another site must not block the visitor
func TestVerifyCrossSite(t *testing.T) {
	for _, tc := range []struct {
		site    string // Sec-Fetch-Site; empty: not sent
		code    int
		blocked bool
	}{
		{"cross-site", http.StatusForbidden, false},
		{"same-site", http.StatusForbidden, false},
		{"same-origin", http.StatusSeeOther, true},
		{"", http.StatusSeeOther, true},
	} {
		t.Run("site="+tc.site, func(t *testing.T) {
			freshBlocker(t)
			r := httptest.NewRequest("POST", "/__gate/verify", strings.NewReader("next=/"))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tc.site != "" {
				r.Header.Set("Sec-Fetch-Site", tc.site)
			}
			rec := httptest.NewRecorder()
			verify(rec, r)
			if rec.Code != tc.code {
				t.Errorf("status = %d, want %d", rec.Code, tc.code)
			}
			if got := blk.blocked(clientIP(r)); got != tc.blocked {
				t.Errorf("blocked = %v, want %v", got, tc.blocked)
			}
		})
	}
}

// Body not fully read (user left, connection dropped) or malformed: 400, no siteverify call, no block
func TestVerifyBadBody(t *testing.T) {
	freshBlocker(t)
	for name, body := range map[string]io.Reader{
		"interrupted": io.MultiReader(strings.NewReader("next=/x&cf-turnstile-response=ab"), errReader{}),
		"bad escape":  strings.NewReader("cf-turnstile-response=abc%zz"),
	} {
		r := httptest.NewRequest("POST", "/__gate/verify", body)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.RemoteAddr = "203.0.113.5:1234"
		rec := httptest.NewRecorder()
		verify(rec, r)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: got %d, want 400", name, rec.Code)
		}
		if blk.blocked("203.0.113.5") {
			t.Fatalf("%s: blocked", name)
		}
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestVerifySignals(t *testing.T) {
	defer func(old string) { siteverifyURL = old }(siteverifyURL)
	defer func(old []byte) { gateKey = old }(gateKey)
	gateKey = []byte("k")

	cases := []struct {
		name      string
		resp      string
		afterOne  bool // blocked after the first hit
		afterTwo  bool // blocked after the second hit within 10 minutes
		wantOK    bool
		transport bool // simulate a connection error
	}{
		{"success", `{"success":true,"hostname":"example.com"}`, false, false, true, false},
		{"success trailing dot", `{"success":true,"hostname":"EXAMPLE.com."}`, false, false, true, false},
		{"hostname mismatch", `{"success":true,"hostname":"evil.com"}`, true, true, false, false},
		{"invalid-input-response", `{"success":false,"error-codes":["invalid-input-response"]}`, true, true, false, false},
		{"bad-request", `{"success":false,"error-codes":["bad-request"]}`, true, true, false, false},
		{"timeout-or-duplicate", `{"success":false,"error-codes":["timeout-or-duplicate"]}`, false, true, false, false},
		{"missing-input-secret", `{"success":false,"error-codes":["missing-input-secret"]}`, false, false, false, false},
		{"invalid-input-secret", `{"success":false,"error-codes":["invalid-input-secret","invalid-input-response"]}`, false, false, false, false},
		{"internal-error", `{"success":false,"error-codes":["internal-error"]}`, false, false, false, false},
		{"no codes", `{"success":false}`, false, false, false, false},
		{"bad json", `not json`, false, false, false, false},
		{"connection error", "", false, false, false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			now := freshBlocker(t)
			sv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r.ParseForm()
				if r.PostFormValue("response") != "tok" || r.PostFormValue("remoteip") != "203.0.113.5" {
					t.Errorf("unexpected form %v", r.PostForm)
				}
				io.WriteString(w, c.resp)
			}))
			siteverifyURL = sv.URL
			if c.transport {
				sv.Close()
			} else {
				defer sv.Close()
			}

			rec := postVerify("next=/x&cf-turnstile-response=tok")
			if ok := strings.Contains(rec.Header().Get("Set-Cookie"), cookieName+"="); ok != c.wantOK {
				t.Fatalf("cookie set = %v, want %v", ok, c.wantOK)
			}
			if !c.wantOK && !strings.HasPrefix(rec.Header().Get("Location"), "/__gate?err=1") {
				t.Errorf("Location %q", rec.Header().Get("Location"))
			}
			if got := blk.blocked("203.0.113.5"); got != c.afterOne {
				t.Fatalf("after 1st: blocked = %v, want %v", got, c.afterOne)
			}
			*now = now.Add(5 * time.Minute)
			postVerify("next=/x&cf-turnstile-response=tok")
			if got := blk.blocked("203.0.113.5"); got != c.afterTwo {
				t.Errorf("after 2nd: blocked = %v, want %v", got, c.afterTwo)
			}
		})
	}
}

func TestBlockerDurations(t *testing.T) {
	now := freshBlocker(t)
	const ip = "203.0.113.9"
	steps := []struct {
		advance time.Duration
		want    time.Duration
	}{
		{0, time.Hour},
		{2 * time.Hour, 24 * time.Hour},
		{25 * time.Hour, 7 * 24 * time.Hour},
	}
	for i, s := range steps {
		*now = now.Add(s.advance)
		if !blk.hit(ip, "bad_cookie", "") {
			t.Fatalf("step %d: not blocked", i)
		}
		if got := blk.m[ip].until.Sub(*now); got != s.want {
			t.Errorf("step %d: duration %v, want %v", i, got, s.want)
		}
	}
	if !blk.blocked("::ffff:" + ip) {
		t.Error("IPv4-mapped form not blocked")
	}
	// Another hit while blocked does not escalate
	strikes := blk.m[ip].strikes
	blk.hit(ip, "bad_cookie", "")
	if blk.m[ip].strikes != strikes {
		t.Error("strike added while blocked")
	}
	// More than 7 days since the last block -> reset, starting again at 1 hour
	*now = now.Add(15 * 24 * time.Hour)
	blk.hit(ip, "bad_cookie", "")
	if o := blk.m[ip]; o.strikes != 1 || o.until.Sub(*now) != time.Hour {
		t.Errorf("after 7-day window: strikes %d, duration %v", o.strikes, o.until.Sub(*now))
	}
	*now = now.Add(time.Hour)
	if blk.blocked(ip) {
		t.Error("still blocked after expiry")
	}
}

func TestBlockerWeak(t *testing.T) {
	now := freshBlocker(t)
	const ip = "198.51.100.7"
	if blk.hit(ip, "verify_fail", "weak") {
		t.Fatal("1st weak blocked")
	}
	*now = now.Add(11 * time.Minute)
	if blk.hit(ip, "verify_fail", "weak") {
		t.Fatal("weak after 11 min blocked")
	}
	*now = now.Add(9 * time.Minute)
	if !blk.hit(ip, "verify_fail", "weak") {
		t.Fatal("2nd weak within 10 min not blocked")
	}
	if blk.m[ip].strikes != 1 {
		t.Errorf("strikes %d", blk.m[ip].strikes)
	}
}

func TestBlockerPrivate(t *testing.T) {
	freshBlocker(t)
	for _, ip := range []string{"10.1.2.3", "172.17.0.1", "192.168.1.5", "127.0.0.1", "169.254.1.1", "::1", "fe80::1", "fe80::1%eth0", "fd00::1", "fc00::1", "fd17::2", "::ffff:192.168.1.5", "::ffff:127.0.0.1", "not-an-ip", ""} {
		if blk.hit(ip, "bad_cookie", "") || blk.blocked(ip) {
			t.Errorf("%q blocked", ip)
		}
	}
	if len(blk.m) != 0 {
		t.Errorf("table has %d entries", len(blk.m))
	}
}

func TestBlockerFull(t *testing.T) {
	now := freshBlocker(t)
	blk.max = 3
	blk.hit("203.0.113.1", "bad_cookie", "")
	*now = now.Add(time.Minute)
	blk.hit("203.0.113.2", "bad_cookie", "")
	*now = now.Add(time.Minute)
	blk.hit("203.0.113.3", "bad_cookie", "")
	// Everything blocked -> reject new entries
	if blk.hit("203.0.113.4", "bad_cookie", "") || len(blk.m) != 3 {
		t.Fatalf("added while table full of blocked entries: %d", len(blk.m))
	}
	// No rescan before the earliest expiry
	if want := now.Add(-2*time.Minute + time.Hour); !blk.fullTill.Equal(want) {
		t.Errorf("fullTill = %v, want %v", blk.fullTill, want)
	}
	// .1 and .2 are no longer blocked (only strike records left); evict .1, which has the oldest lastHit
	*now = now.Add(time.Hour - time.Second)
	if !blk.hit("203.0.113.4", "bad_cookie", "") {
		t.Fatal("new attacker not blocked")
	}
	if _, ok := blk.m["203.0.113.1"]; ok {
		t.Error("oldest entry not evicted")
	}
	if _, ok := blk.m["203.0.113.2"]; !ok {
		t.Error("wrong entry evicted")
	}
	if len(blk.m) != 3 {
		t.Errorf("entries %d", len(blk.m))
	}
}

func TestBlockerSweep(t *testing.T) {
	now := freshBlocker(t)
	blk.hit("203.0.113.1", "bad_cookie", "")
	blk.hit("203.0.113.2", "verify_fail", "weak")
	if n, b := blk.sweep(); n != 2 || b != 1 {
		t.Fatalf("sweep = %d,%d", n, b)
	}
	*now = now.Add(11 * time.Minute)
	if n, b := blk.sweep(); n != 1 || b != 1 {
		t.Fatalf("after 11m sweep = %d,%d", n, b)
	}
	*now = now.Add(2 * time.Hour)
	if n, b := blk.sweep(); n != 1 || b != 0 {
		t.Fatalf("after unblock sweep = %d,%d (strike record kept)", n, b)
	}
	*now = now.Add(7 * 24 * time.Hour)
	if n, _ := blk.sweep(); n != 0 {
		t.Fatalf("after 7d sweep = %d", n)
	}
}

// Fake listener: hands out connections with the given source addresses in order (no real IPv6 network needed)
type fakeListener struct {
	net.Listener
	conns chan net.Conn
}

func (l fakeListener) Accept() (net.Conn, error) {
	c, ok := <-l.conns
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}

type addrConn struct {
	net.Conn
	remote net.Addr
}

func (c addrConn) RemoteAddr() net.Addr { return c.remote }

func TestBlockListener(t *testing.T) {
	freshBlocker(t)
	blk.hit("203.0.113.9", "bad_cookie", "")
	blk.hit("2001:db8:1:2::5", "bad_cookie", "")

	fl := fakeListener{conns: make(chan net.Conn, 8)}
	ln := blockListener{fl, blk}
	var clients []net.Conn
	feed := func(addr string) {
		s, c := net.Pipe()
		clients = append(clients, c)
		fl.conns <- addrConn{s, net.TCPAddrFromAddrPort(netip.MustParseAddrPort(addr))}
	}
	feed("203.0.113.9:1000")
	feed("[2001:db8:1:2:ffff::1]:1000") // another address in the same /64
	feed("[::ffff:203.0.113.9]:1000")
	feed("[2001:db8:1:3::5]:1000")
	feed("[fd17::1]:1000")
	feed("203.0.113.10:1000")
	close(fl.conns)
	defer func() {
		for _, c := range clients {
			c.Close()
		}
	}()

	for i, want := range []string{"[2001:db8:1:3::5]:1000", "[fd17::1]:1000", "203.0.113.10:1000"} {
		c, err := ln.Accept()
		if err != nil {
			t.Fatalf("accept %d: %v", i, err)
		}
		if got := c.RemoteAddr().String(); got != want {
			t.Errorf("accepted %s, want %s", got, want)
		}
	}
	if _, err := ln.Accept(); err == nil {
		t.Error("extra conn accepted")
	}
	// Rejected connections are closed
	for _, c := range clients[:3] {
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err != io.EOF {
			t.Errorf("blocked conn not closed: %v", err)
		}
	}
}

func TestStripGateCookie(t *testing.T) {
	cases := []struct {
		name string
		in   []string // each element is one Cookie header (HTTP/2 may split them)
		want string
	}{
		{"no cookie", nil, ""},
		{"only gate", []string{"__gate=1.a"}, ""},
		{"no gate", []string{"id=abc; lang=zh-TW"}, "id=abc; lang=zh-TW"},
		{"gate between others", []string{"id=abc; __gate=1.a; lang=zh-TW"}, "id=abc; lang=zh-TW"},
		{"duplicate gate", []string{"__gate=1.a; id=abc; __gate=junk"}, "id=abc"},
		{"split headers", []string{"id=abc", "__gate=1.a", "lang=zh-TW"}, "id=abc; lang=zh-TW"},
		{"similar names kept", []string{"__gate2=x; __gate=1.a; x__gate=y; __GATE=z"}, "__gate2=x; x__gate=y; __GATE=z"},
		{"quoted and base64 values", []string{`a="q"; __gate=1.a; b=eA==`}, `a="q"; b=eA==`},
		// Other cookies are forwarded unchanged, including content that net/http refuses to parse
		{"json value", []string{`a={"k":1}; __gate=1.a; b=1`}, `a={"k":1}; b=1`},
		{"non-ascii value", []string{"a=中文; __gate=1.a; b=1"}, "a=中文; b=1"},
		{"brackets in name", []string{"a[0]=1; __gate=1.a; b=1"}, "a[0]=1; b=1"},
		{"space and comma", []string{"a=x y; __gate=1.a; b=x,y"}, "a=x y; b=x,y"},
		{"no equals sign", []string{"flag; __gate=1.a; b=1"}, "flag; b=1"},
		{"unparsable gate", []string{`__gate="x; __gate; __gate = 1.a;__gate=中; b=1`}, "b=1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			for _, v := range c.in {
				r.Header.Add("Cookie", v)
			}
			stripGateCookie(r)
			if got := strings.Join(r.Header.Values("Cookie"), "; "); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// DSM trusts the IP headers sent by the gate, so nothing the client sends in them may get through
func TestProxyHeaders(t *testing.T) {
	var got http.Header
	var gotHost string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, gotHost = r.Header.Clone(), r.Host
	}))
	defer up.Close()
	defer func(u *url.URL) { upstream = u }(upstream)
	upstream, _ = url.Parse(up.URL)

	const forged = "198.51.100.66"
	r := httptest.NewRequest("GET", "/x", nil)
	r.Host = "nas.example.com"
	r.RemoteAddr = "203.0.113.5:1234"
	for _, h := range []string{
		"X-Real-IP", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded", "X-Client-IP",
		"True-Client-IP", "X-Cluster-Client-IP", "CF-Connecting-IP", "X-Original-Forwarded-For",
	} {
		r.Header.Set(h, forged)
	}
	r.Header.Set("Cookie", cookieName+"=secret; id=1")
	rec := httptest.NewRecorder()
	newProxy().ServeHTTP(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", rec.Code)
	}

	if gotHost != "nas.example.com" {
		t.Errorf("Host = %q", gotHost)
	}
	for h, want := range map[string]string{
		"X-Real-IP":         "203.0.113.5",
		"X-Forwarded-For":   "203.0.113.5",
		"X-Forwarded-Proto": "https",
		"X-Forwarded-Host":  "nas.example.com",
		"Cookie":            "id=1",
	} {
		if v := got.Values(h); len(v) != 1 || v[0] != want {
			t.Errorf("%s = %q, want %q", h, v, want)
		}
	}
	for h, v := range got {
		if strings.Contains(strings.Join(v, ","), forged) {
			t.Errorf("forged value reached the upstream in %s", h)
		}
	}
}

func TestHandler(t *testing.T) {
	freshBlocker(t)
	defer func(old []string) { allowedHosts = old }(allowedHosts)
	defer func(old []byte) { gateKey = old }(gateKey)
	allowedHosts = []string{"example.com"}
	gateKey = []byte("k")
	future := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
	good := future + "." + sign(future)
	gateKey = []byte("old")
	stale := future + "." + sign(future)
	gateKey = []byte("k")

	proxied := false
	h := newHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied = true
		io.WriteString(w, "upstream")
	}))
	do := func(ip, host, p string, cookies ...string) *httptest.ResponseRecorder {
		proxied = false
		r := httptest.NewRequest("GET", p, nil)
		r.RemoteAddr = ip + ":1234"
		r.Host = host
		r.Header.Set("Accept", "text/html")
		for _, v := range cookies {
			r.AddCookie(&http.Cookie{Name: cookieName, Value: v})
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}

	for _, host := range []string{"1.2.3.4", "other.com", "[::1]:8443"} {
		if rec := do("203.0.113.1", host, "/"); rec.Code != http.StatusMisdirectedRequest {
			t.Errorf("host %q: %d, want 421", host, rec.Code)
		}
	}
	for _, host := range []string{"EXAMPLE.com", "example.com.", "example.com:8443"} {
		if rec := do("203.0.113.1", host, "/", good); rec.Code != http.StatusOK || !proxied {
			t.Errorf("host %q: %d proxied=%v", host, rec.Code, proxied)
		}
	}
	if blk.blocked("203.0.113.1") {
		t.Fatal("host mismatch blocked")
	}

	// The verification page has security headers, proxied responses do not
	rec := do("203.0.113.1", "example.com", "/__gate")
	for k, v := range map[string]string{"Content-Security-Policy": "frame-ancestors 'none'", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"} {
		if got := rec.Header().Get(k); got != v {
			t.Errorf("/__gate %s = %q", k, got)
		}
	}
	rec = do("203.0.113.1", "example.com", "/x", good)
	if rec.Header().Get("Content-Security-Policy") != "" || rec.Header().Get("Referrer-Policy") != "" {
		t.Error("security headers on proxied response")
	}

	// No cookie -> redirect to the verification page, not an event
	rec = do("203.0.113.2", "example.com", "/x")
	if rec.Code != http.StatusFound || rec.Header().Get("Set-Cookie") != "" {
		t.Errorf("none: %d %q", rec.Code, rec.Header().Get("Set-Cookie"))
	}
	// Rotated GATE_KEY -> clear the cookie, redirect to the verification page, no block
	rec = do("203.0.113.2", "example.com", "/x", stale)
	sc := rec.Header().Get("Set-Cookie")
	if rec.Code != http.StatusFound || !strings.Contains(sc, cookieName+"=;") || !strings.Contains(sc, "Max-Age=0") || !strings.Contains(sc, "Path=/") {
		t.Errorf("badsig: %d %q", rec.Code, sc)
	}
	// One malformed plus one valid -> pass
	if rec = do("203.0.113.2", "example.com", "/x", "junk", good); !proxied {
		t.Errorf("malformed+valid: %d", rec.Code)
	}
	if blk.blocked("203.0.113.2") {
		t.Fatal("blocked without bad_cookie")
	}

	// All malformed -> bad_cookie -> 403 and blocked; later requests get 403 + Connection: close
	rec = do("203.0.113.3", "example.com", "/x", "junk", "a.b")
	if rec.Code != http.StatusForbidden || !blk.blocked("203.0.113.3") {
		t.Fatalf("bad_cookie: %d blocked=%v", rec.Code, blk.blocked("203.0.113.3"))
	}
	rec = do("203.0.113.3", "example.com", "/x", good)
	if rec.Code != http.StatusForbidden || rec.Header().Get("Connection") != "close" || proxied {
		t.Errorf("blocked request: %d %q", rec.Code, rec.Header().Get("Connection"))
	}

	// Private IP: still 403, but not blocked
	if rec = do("192.168.1.5", "example.com", "/x", "junk"); rec.Code != http.StatusForbidden {
		t.Errorf("private bad_cookie: %d", rec.Code)
	}
	if rec = do("192.168.1.5", "example.com", "/x", good); !proxied {
		t.Error("private IP blocked")
	}
}

func TestTrustCFBlocked(t *testing.T) {
	freshBlocker(t)
	defer func(old bool) { trustCF = old }(trustCF)
	trustCF = true
	blk.hit("203.0.113.8", "bad_cookie", "")
	blk.hit("2001:db8:9:9::1", "bad_cookie", "")
	h := newHandler(http.NotFoundHandler())
	// IPv6 is matched by /64: another address in the same prefix is blocked too
	for _, ip := range []string{"203.0.113.8", "2001:db8:9:9::abcd"} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("CF-Connecting-IP", ip)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != http.StatusForbidden || rec.Header().Get("Connection") != "close" {
			t.Errorf("%s: got %d %q", ip, rec.Code, rec.Header().Get("Connection"))
		}
	}
}

func TestBlocklist(t *testing.T) {
	now := freshBlocker(t)
	blk.hit("203.0.113.50", "bad_cookie", "")
	blk.hit("2001:db8::1", "bad_cookie", "")
	blk.hit("198.51.100.7", "verify_fail", "strong")
	blk.hit("198.51.100.8", "verify_fail", "weak") // recorded only, not blocked
	blk.m["198.51.100.9"] = &offender{until: now.Add(-time.Second), strikes: 1, lastHit: now.Add(-time.Hour)}
	*now = now.Add(60 * time.Second)

	get := func(method, p string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		serveBlocklist(rec, httptest.NewRequest(method, p, nil))
		return rec
	}
	rec := get("GET", "/blocklist.json")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("got %d %v", rec.Code, rec.Header())
	}
	var out struct {
		Generated string  `json:"generated"`
		Items     []entry `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Generated != "2026-10-31T09:01:00Z" {
		t.Errorf("generated %q", out.Generated)
	}
	want := map[string]entry{
		"203.0.113.50":  {"203.0.113.50", 3540, "bad_cookie", 1},
		"198.51.100.7":  {"198.51.100.7", 3540, "verify_fail", 1},
		"2001:db8::/64": {"2001:db8::/64", 3540, "bad_cookie", 1},
	}
	if len(out.Items) != len(want) {
		t.Fatalf("items %+v", out.Items)
	}
	for _, it := range out.Items {
		if want[it.IP] != it {
			t.Errorf("item %+v", it)
		}
	}
	for _, w := range []string{`{"ip":"203.0.113.50","ttl":3540,"event":"bad_cookie","strike":1}`, `{"ip":"2001:db8::/64","ttl":3540,"event":"bad_cookie","strike":1}`} {
		if !strings.Contains(rec.Body.String(), w) {
			t.Errorf("body missing %s: %s", w, rec.Body.String())
		}
	}

	// An empty array, not null, when there are no entries
	freshBlocker(t)
	if body := get("GET", "/blocklist.json").Body.String(); !strings.Contains(body, `"items":[]`) {
		t.Errorf("empty body %q", body)
	}
	for _, c := range []struct {
		method, path string
		code         int
	}{
		{"POST", "/blocklist.json", http.StatusMethodNotAllowed},
		{"HEAD", "/blocklist.json", http.StatusMethodNotAllowed},
		{"GET", "/", http.StatusNotFound},
		{"GET", "/blocklist.json/x", http.StatusNotFound},
	} {
		if got := get(c.method, c.path).Code; got != c.code {
			t.Errorf("%s %s: %d, want %d", c.method, c.path, got, c.code)
		}
	}
}

func TestBlocklistTruncate(t *testing.T) {
	now := freshBlocker(t)
	for i := range blocklistMax + 5 {
		ip := fmt.Sprintf("203.0.%d.%d", i/250, i%250+1)
		blk.m[ip] = &offender{until: now.Add(time.Duration(i+1) * time.Second), strikes: 1, event: "bad_cookie"}
	}
	rec := httptest.NewRecorder()
	serveBlocklist(rec, httptest.NewRequest("GET", "/blocklist.json", nil))
	var out struct{ Items []entry }
	json.Unmarshal(rec.Body.Bytes(), &out)
	if len(out.Items) != blocklistMax {
		t.Fatalf("items %d", len(out.Items))
	}
	if out.Items[0].TTL != blocklistMax+5 || out.Items[len(out.Items)-1].TTL != 6 {
		t.Errorf("not longest ttl first: %d..%d", out.Items[0].TTL, out.Items[len(out.Items)-1].TTL)
	}
}

func TestBlockKey(t *testing.T) {
	for ip, want := range map[string]string{
		"203.0.113.5":             "203.0.113.5",
		"::ffff:203.0.113.5":      "203.0.113.5",
		"2001:db8:1:2:3:4:5:6":    "2001:db8:1:2::/64",
		"2001:DB8:1:2::1":         "2001:db8:1:2::/64",
		"2001:db8:1:2::1%eth0":    "2001:db8:1:2::/64",
		"2001:db8::1":             "2001:db8::/64",
		"ffff:ffff:ffff:ffff:1::": "ffff:ffff:ffff:ffff::/64",
	} {
		if got, ok := blockKey(ip); !ok || got != want {
			t.Errorf("blockKey(%q) = %q, %v; want %q", ip, got, ok, want)
		}
	}
	for _, ip := range []string{"192.168.1.5", "::ffff:10.0.0.1", "::1", "fc00::1", "fdff::1", "fe80::1", "febf::1", "x", ""} {
		if k, ok := blockKey(ip); ok {
			t.Errorf("blockKey(%q) = %q, want never blocked", ip, k)
		}
	}
}

func TestBlockerIPv6(t *testing.T) {
	freshBlocker(t)
	if !blk.hit("2001:db8:1:2::5", "bad_cookie", "") {
		t.Fatal("not blocked")
	}
	if !blk.blocked("2001:db8:1:2:abcd:ef01:2345:6789") {
		t.Error("same /64 not blocked")
	}
	if blk.blocked("2001:db8:1:3::5") || blk.blocked("2001:db8:1::5") {
		t.Error("other /64 blocked")
	}
	// Another hit from a different address in the same /64: already blocked, no escalation
	blk.hit("2001:db8:1:2::6", "bad_cookie", "")
	if o := blk.m["2001:db8:1:2::/64"]; len(blk.m) != 1 || o == nil || o.strikes != 1 {
		t.Errorf("table %v", blk.m)
	}
}

func TestHandlerIPv6(t *testing.T) {
	freshBlocker(t)
	defer func(old []string) { allowedHosts = old }(allowedHosts)
	allowedHosts = nil
	proxied := false
	h := newHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { proxied = true }))
	do := func(ip string, cookies ...string) *httptest.ResponseRecorder {
		proxied = false
		r := httptest.NewRequest("GET", "/x", nil)
		r.RemoteAddr = "[" + ip + "]:1234"
		r.Header.Set("Accept", "text/html")
		for _, v := range cookies {
			r.AddCookie(&http.Cookie{Name: cookieName, Value: v})
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}
	if rec := do("2001:db8:5:6::1", "junk"); rec.Code != http.StatusForbidden || !blk.blocked("2001:db8:5:6::1") {
		t.Fatalf("bad_cookie: %d", rec.Code)
	}
	if _, ok := blk.m["2001:db8:5:6::/64"]; !ok {
		t.Errorf("table %v", blk.m)
	}
	rec := do("2001:db8:5:6:1:2:3:4")
	if rec.Code != http.StatusForbidden || rec.Header().Get("Connection") != "close" || proxied {
		t.Errorf("same /64: %d %q", rec.Code, rec.Header().Get("Connection"))
	}
	if rec := do("2001:db8:5:7::1"); rec.Code != http.StatusFound {
		t.Errorf("other /64: %d", rec.Code)
	}
	// ULA (e.g. an address behind the router's NAT): still 403, but not blocked
	if rec := do("fd17::1", "junk"); rec.Code != http.StatusForbidden || len(blk.m) != 1 {
		t.Errorf("ula bad_cookie: %d entries=%d", rec.Code, len(blk.m))
	}
	if rec := do("fd17::1"); rec.Code != http.StatusFound {
		t.Errorf("ula after bad_cookie: %d", rec.Code)
	}
}

// The longest entry x blocklistMax must stay below the 64512 bytes of RouterOS /tool/fetch
func TestBlocklistWorstSize(t *testing.T) {
	now := freshBlocker(t)
	for i := range blocklistMax + 10 {
		k := fmt.Sprintf("ffff:ffff:ffff:%04x::/64", 0xf000+i)
		blk.m[k] = &offender{until: now.Add(strikeWindow), strikes: 999, event: "verify_fail"}
	}
	rec := httptest.NewRecorder()
	serveBlocklist(rec, httptest.NewRequest("GET", "/blocklist.json", nil))
	body := rec.Body.String()
	// With equal ttl, map order decides which entries survive truncation; all have the same length, so only check the format
	if !regexp.MustCompile(`\[\{"ip":"ffff:ffff:ffff:f[0-9a-f]{3}::/64","ttl":604800,"event":"verify_fail","strike":999\},`).MatchString(body) {
		t.Fatalf("unexpected item format: %.200s", body)
	}
	if n := strings.Count(body, `"ip"`); n != blocklistMax {
		t.Fatalf("items %d", n)
	}
	if len(body) >= 64512 {
		t.Errorf("worst-case blocklist %d bytes >= 64512", len(body))
	}
	t.Logf("worst-case blocklist: %d bytes", len(body))
}

func TestStrictSNI(t *testing.T) {
	freshBlocker(t)
	defer func(old []string) { allowedHosts = old }(allowedHosts)
	cert := &tls.Certificate{}
	calls := 0
	get := strictSNI(func(*tls.ClientHelloInfo) (*tls.Certificate, error) { calls++; return cert, nil })

	allowedHosts = nil
	if c, err := get(&tls.ClientHelloInfo{}); c != cert || err != nil {
		t.Error("no ALLOWED_HOSTS should not check SNI")
	}
	allowedHosts = []string{"example.com"}
	for sni, ok := range map[string]bool{"example.com": true, "EXAMPLE.COM": true, "example.com.": true, "": false, "other.com": false, "203.0.113.1": false} {
		calls = 0
		c, err := get(&tls.ClientHelloInfo{ServerName: sni})
		if ok != (c == cert && err == nil && calls == 1) {
			t.Errorf("sni %q: cert=%v err=%v", sni, c != nil, err)
		}
		if !ok && (c != nil || calls != 0) {
			t.Errorf("sni %q: certificate returned", sni)
		}
	}
	if len(blk.m) != 0 {
		t.Error("SNI mismatch created an event")
	}
}

func TestServeFont(t *testing.T) {
	rec := httptest.NewRecorder()
	serveFont(rec, httptest.NewRequest("GET", "/__gate/h.woff2", nil))
	if rec.Code != http.StatusOK {
		t.Errorf("status %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "font/woff2" {
		t.Errorf("Content-Type %q", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "public, max-age=31536000, immutable" {
		t.Errorf("Cache-Control %q", cc)
	}
	if len(headingFont) == 0 || !bytes.Equal(rec.Body.Bytes(), headingFont) {
		t.Error("body differs from embedded font")
	}
}

// Names of the environment variables main.go reads: string literals passed as the first argument to os.Getenv or to functions wrapping it (first parameter passed straight to os.Getenv)
func codeEnvVars(t *testing.T, src []byte) (names map[string]bool, helpers []string) {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), "main.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	isGetenv := func(c *ast.CallExpr) bool {
		sel, ok := c.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Getenv" {
			return false
		}
		id, ok := sel.X.(*ast.Ident)
		return ok && id.Name == "os"
	}
	wrap := map[string]bool{}
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Recv != nil || len(fd.Type.Params.List) == 0 || len(fd.Type.Params.List[0].Names) == 0 {
			continue
		}
		p := fd.Type.Params.List[0].Names[0].Name
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			if c, ok := n.(*ast.CallExpr); ok && isGetenv(c) && len(c.Args) == 1 {
				if id, ok := c.Args[0].(*ast.Ident); ok && id.Name == p {
					wrap[fd.Name.Name] = true
				}
			}
			return true
		})
	}
	for h := range wrap {
		helpers = append(helpers, h)
	}
	sort.Strings(helpers)
	names = map[string]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok || len(c.Args) == 0 {
			return true
		}
		id, isIdent := c.Fun.(*ast.Ident)
		if !isGetenv(c) && !(isIdent && wrap[id.Name]) {
			return true
		}
		if lit, ok := c.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if s, err := strconv.Unquote(lit.Value); err == nil {
				names[s] = true
			}
		}
		return true
	})
	return names, helpers
}

// Variable names in the first column of the "## Environment variables" table in docs/configuration.md (up to the next heading)
func docEnvVars(md string) map[string]bool {
	names := map[string]bool{}
	in := false
	nameRe := regexp.MustCompile("`([A-Z][A-Z0-9_]*)`")
	for _, line := range strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n") {
		if strings.HasPrefix(line, "#") {
			in = strings.TrimSpace(line) == "## Environment variables"
			continue
		}
		if !in || !strings.HasPrefix(line, "| `") {
			continue
		}
		cell := strings.SplitN(line[1:], "|", 2)[0]
		for _, m := range nameRe.FindAllStringSubmatch(cell, -1) {
			names[m[1]] = true
		}
	}
	return names
}

// Differences: read by the code but missing in the docs, and listed in the docs but not read by the code
func envVarDrift(code, doc map[string]bool) (missing, extra []string) {
	// Read by the Go runtime, not by main.go
	runtimeVars := map[string]bool{"GOMEMLIMIT": true}
	for k := range code {
		if !doc[k] {
			missing = append(missing, k)
		}
	}
	for k := range doc {
		if !code[k] && !runtimeVars[k] {
			extra = append(extra, k)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	return
}

func TestConfigDocEnvVars(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	md, err := os.ReadFile("docs/configuration.md")
	if err != nil {
		t.Fatal(err)
	}
	code, helpers := codeEnvVars(t, src)
	doc := docEnvVars(string(md))
	if len(code) == 0 || len(doc) == 0 {
		t.Fatalf("no variables parsed: code=%v doc=%v", code, doc)
	}
	t.Logf("helpers=%v code=%d doc=%d", helpers, len(code), len(doc))
	missing, extra := envVarDrift(code, doc)
	if len(missing) > 0 {
		t.Errorf("read by main.go but missing in docs/configuration.md: %v", missing)
	}
	if len(extra) > 0 {
		t.Errorf("listed in docs/configuration.md but not read by main.go: %v", extra)
	}

	// Make sure the comparison really detects drift: rename one row
	renamed := strings.Replace(string(md), "| `LISTEN` |", "| `LISTEN_ADDR` |", 1)
	if renamed == string(md) {
		t.Fatal("LISTEN row not found in docs/configuration.md")
	}
	missing, extra = envVarDrift(code, docEnvVars(renamed))
	if fmt.Sprint(missing, extra) != "[LISTEN] [LISTEN_ADDR]" {
		t.Errorf("after rename: missing=%v extra=%v", missing, extra)
	}
}

// The font subset only has the characters recorded in gate-heading.txt; other characters silently fall back to a system font
func TestHeadingFontMatchesPage(t *testing.T) {
	src, err := os.ReadFile("web/gate.html")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`<h1>([^<]+)</h1>`).FindSubmatch(src)
	if m == nil {
		t.Fatal("no <h1> found in web/gate.html")
	}
	txt, err := os.ReadFile("web/fonts/gate-heading.txt")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.TrimSpace(string(txt)), string(m[1]); got != want {
		t.Errorf("heading font was generated for %q but the page says %q; run: python web/fonts/subset.py", got, want)
	}
}
