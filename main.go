package main

import (
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"log"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed index.html
var indexHTML string

const usage = `usage: envelope [flags]

Serves the Envelope page, the public key directory and the day keys.
Listen on loopback or a Unix socket and put an identity-injecting proxy
in front (tailscale serve): the user header is trusted as is.

flags:
`

const example = `
endpoints:
  GET  /               the page
  GET  /api/me         {"login","name","today","keep"}, identity from the proxy
  GET  /api/keys       [{"login","name","keys":[b64url]}]
  POST /api/keys       {"key":b64url,"device"} registers a key for the caller
  DELETE /api/keys/{k} removes one of the caller's keys
  GET  /api/day        {"day","key"} for today (UTC)
  GET  /api/day/{n}    {"day","key"}, 410 once forgotten

example:
  envelope -addr 127.0.0.1:8378 -rpid example.ts.net &
  tailscale serve --bg --https=8443 http://127.0.0.1:8378

on a shared Linux server, everything in one directory only root enters:
  mkdir -m 700 /opt/envelope && cp envelope /opt/envelope/
  /opt/envelope/envelope -addr unix:envelope.sock -rpid example.ts.net
  tailscale serve --bg unix:/opt/envelope/envelope.sock

relative -data and unix: paths are taken next to the executable.
`

// maxKeysPerUser bounds envelope size: every envelope carries one slot per
// recipient key. The oldest key goes first.
const maxKeysPerUser = 8

type person struct {
	Login string    `json:"login"`
	Name  string    `json:"name"`
	Keys  []keyInfo `json:"keys"`
}

// keyInfo carries what a person needs to tell their keys apart when
// cleaning up: the device that registered it and the day.
type keyInfo struct {
	Key    string `json:"key"`
	Device string `json:"device,omitempty"`
	Added  string `json:"added"`
}

const maxDeviceLen = 40

type server struct {
	dir        string
	keep       int64
	userHeader string
	nameHeader string
	now        func() time.Time
	page       []byte
	csp        string

	mu     sync.Mutex
	people map[string]*person
}

func main() {
	if slices.ContainsFunc(os.Args[1:], func(a string) bool { return a == "-h" || a == "-help" || a == "--help" }) {
		flag.CommandLine.SetOutput(os.Stdout)
	}
	addr := flag.String("addr", "127.0.0.1:8378", "listen address, host:port or unix:path")
	dir := flag.String("data", "data", "directory for keys.json and day keys")
	keep := flag.Int64("keep", 3, "days an envelope stays openable, counting the day it was sealed")
	rpid := flag.String("rpid", "", "WebAuthn RP ID; empty uses the page host. Permanent: changing it loses every key")
	userHeader := flag.String("user-header", "Tailscale-User-Login", "header carrying the caller's login")
	nameHeader := flag.String("name-header", "Tailscale-User-Name", "header carrying the caller's display name")
	flag.Usage = func() {
		_, _ = fmt.Fprint(flag.CommandLine.Output(), usage)
		flag.PrintDefaults()
		_, _ = fmt.Fprint(flag.CommandLine.Output(), example)
	}
	flag.Parse()

	*dir = besideExecutable(*dir)
	s, err := newServer(*dir, *keep, *rpid, *userHeader, *nameHeader)
	if err != nil {
		log.Fatal(err)
	}
	ln, err := listen(*addr)
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{
		Handler:           s.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		for range time.Tick(time.Hour) {
			s.mu.Lock()
			s.forget(s.today() - s.keep)
			s.mu.Unlock()
		}
	}()
	log.Printf("envelope on %s, data in %s", *addr, *dir) // #nosec G706 -- the operator's own flags
	log.Fatal(srv.Serve(ln))
}

// besideExecutable keeps an installation in one directory, wherever it was
// copied: a relative path is taken next to the real executable, not the
// working directory of whoever started it.
func besideExecutable(path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	exe, err := os.Executable()
	if err != nil {
		return path
	}
	real, err := filepath.EvalSymlinks(exe)
	if err == nil {
		exe = real
	}
	return filepath.Join(filepath.Dir(exe), path)
}

// listen opens a TCP address or a Unix socket. The server trusts the
// identity header, so whoever can connect can claim any login: on a shared
// machine a socket readable only by its owner (and root, where tailscaled
// runs) keeps other local users out, which a loopback port does not.
func listen(addr string) (net.Listener, error) {
	path, ok := strings.CutPrefix(addr, "unix:")
	if !ok {
		return net.Listen("tcp", addr)
	}
	path = besideExecutable(path)
	// sun_path holds 104 bytes on macOS and 108 on Linux; past that bind
	// only says "invalid argument".
	if len(path) > 103 {
		return nil, fmt.Errorf("socket path %s is %d bytes; the system limit is about 104, use a shorter one", path, len(path))
	}
	fi, err := os.Lstat(path)
	if err == nil && fi.Mode()&os.ModeSocket != 0 {
		err = os.Remove(path)
		if err != nil {
			return nil, err
		}
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	err = os.Chmod(path, 0o600)
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

func newServer(dir string, keep int64, rpid, userHeader, nameHeader string) (*server, error) {
	if keep < 1 {
		return nil, errors.New("-keep must be at least 1")
	}
	err := os.MkdirAll(filepath.Join(dir, "days"), 0o700) // #nosec G703 -- dir is the operator's -data flag
	if err != nil {
		return nil, err
	}
	s := &server{
		dir:        dir,
		keep:       keep,
		userHeader: userHeader,
		nameHeader: nameHeader,
		now:        time.Now,
		people:     map[string]*person{},
	}
	s.page, s.csp = buildPage(rpid)
	s.forget(s.today() - s.keep)
	b, err := os.ReadFile(filepath.Join(dir, "keys.json")) // #nosec G304 G703 -- dir is the operator's -data flag
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var list []*person
	err = json.Unmarshal(b, &list)
	if err != nil {
		return nil, fmt.Errorf("keys.json: %w", err)
	}
	for _, p := range list {
		if p == nil || p.Login == "" {
			return nil, errors.New("keys.json: entry without login")
		}
		s.people[p.Login] = p
	}
	return s, nil
}

var inlineRe = regexp.MustCompile(`(?s)<(script|style)>(.*?)</(?:script|style)>`)

// buildPage fills the RP ID and derives a CSP that allows exactly the
// inline script and style of the page, nothing loaded from elsewhere.
func buildPage(rpid string) ([]byte, string) {
	page := strings.Replace(indexHTML, "{{RPID}}", html.EscapeString(rpid), 1)
	return []byte(page), inlineCSP(page) + "; connect-src 'self'; frame-ancestors 'none'"
}

// inlineCSP allows the inline scripts and styles of page by hash and
// nothing else. docs/index.html carries the same policy in a meta tag,
// since GitHub Pages sets no headers.
func inlineCSP(page string) string {
	src := map[string][]string{}
	for _, m := range inlineRe.FindAllStringSubmatch(page, -1) {
		sum := sha256.Sum256([]byte(m[2]))
		src[m[1]] = append(src[m[1]], "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'")
	}
	return "default-src 'none'; script-src " + strings.Join(src["script"], " ") +
		"; style-src " + strings.Join(src["style"], " ") +
		"; img-src data:; base-uri 'none'; form-action 'none'"
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.handlePage)
	mux.HandleFunc("GET /api/me", s.handleMe)
	mux.HandleFunc("GET /api/keys", s.handleKeys)
	mux.HandleFunc("POST /api/keys", s.handleAddKey)
	mux.HandleFunc("DELETE /api/keys/{key}", s.handleRemoveKey)
	mux.HandleFunc("GET /api/day", s.handleToday)
	mux.HandleFunc("GET /api/day/{n}", s.handleDay)
	// The proxy adds the identity to every request from the browser, so a
	// page on another site could otherwise register a key in the caller's
	// name with a form post.
	return http.NewCrossOriginProtection().Handler(mux)
}

func (s *server) handlePage(w http.ResponseWriter, _ *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", s.csp)
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-cache")
	_, _ = w.Write(s.page)
}

// identity reads the caller from the proxy headers. Tailscale sends a
// non-ASCII display name as an RFC 2047 encoded word.
func (s *server) identity(r *http.Request) (string, string) {
	login := r.Header.Get(s.userHeader)
	name := r.Header.Get(s.nameHeader)
	dec, err := new(mime.WordDecoder).DecodeHeader(name)
	if err == nil {
		name = dec
	}
	if name == "" {
		name = login
	}
	return login, name
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

func (s *server) handleMe(w http.ResponseWriter, r *http.Request) {
	login, name := s.identity(r)
	writeJSON(w, map[string]any{"login": login, "name": name, "today": s.today(), "keep": s.keep})
}

func (s *server) handleKeys(w http.ResponseWriter, _ *http.Request) {
	// Encoded under the lock: registration mutates these same values.
	s.mu.Lock()
	b, err := json.Marshal(s.sorted())
	s.mu.Unlock()
	if err != nil {
		http.Error(w, "directory unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(b)
}

func (s *server) sorted() []*person {
	list := make([]*person, 0, len(s.people))
	for _, p := range s.people {
		list = append(list, p)
	}
	slices.SortFunc(list, func(a, b *person) int { return strings.Compare(a.Login, b.Login) })
	return list
}

func (s *server) handleAddKey(w http.ResponseWriter, r *http.Request) {
	login, name := s.identity(r)
	if login == "" {
		http.Error(w, "no identity header: serve behind tailscale serve", http.StatusForbidden)
		return
	}
	if r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "content type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	var in struct {
		Key    string `json:"key"`
		Device string `json:"device"`
	}
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	key, ok := canonicalKey(in.Key)
	if !ok {
		http.Error(w, "key must be 32 bytes, base64url", http.StatusBadRequest)
		return
	}
	device := []rune(strings.TrimSpace(in.Device))
	device = device[:min(len(device), maxDeviceLen)]

	s.mu.Lock()
	defer s.mu.Unlock()
	// One key, one person: the page names a sender by looking the key up.
	for _, other := range s.people {
		if other.Login != login && slices.ContainsFunc(other.Keys, func(k keyInfo) bool { return k.Key == key }) {
			http.Error(w, "key belongs to another login", http.StatusConflict)
			return
		}
	}
	old := s.people[login]
	p := &person{Login: login, Name: name}
	entry := keyInfo{Key: key, Device: string(device), Added: s.now().UTC().Format(time.DateOnly)}
	if old != nil {
		for _, k := range old.Keys {
			if k.Key == key {
				entry.Added = k.Added
				continue
			}
			p.Keys = append(p.Keys, k)
		}
	}
	p.Keys = append(p.Keys, entry)
	if len(p.Keys) > maxKeysPerUser {
		p.Keys = p.Keys[len(p.Keys)-maxKeysPerUser:]
	}
	s.commit(w, login, old, p)
}

// handleRemoveKey is housekeeping: a person drops keys of passkeys they no
// longer use. A key still in use comes back on its next unlock.
func (s *server) handleRemoveKey(w http.ResponseWriter, r *http.Request) {
	login, name := s.identity(r)
	if login == "" {
		http.Error(w, "no identity header: serve behind tailscale serve", http.StatusForbidden)
		return
	}
	key, ok := canonicalKey(r.PathValue("key"))
	if !ok {
		http.Error(w, "key must be 32 bytes, base64url", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.people[login]
	if old == nil || !slices.ContainsFunc(old.Keys, func(k keyInfo) bool { return k.Key == key }) {
		http.Error(w, "no such key", http.StatusNotFound)
		return
	}
	p := &person{Login: login, Name: name}
	p.Keys = slices.DeleteFunc(slices.Clone(old.Keys), func(k keyInfo) bool { return k.Key == key })
	s.commit(w, login, old, p)
}

// canonicalKey re-encodes the key so another spelling of the same bytes
// cannot slip past a comparison.
func canonicalKey(s string) (string, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(raw) != 32 {
		return "", false
	}
	return base64.RawURLEncoding.EncodeToString(raw), true
}

// commit stores p for login, or restores old when the file cannot be
// written, so memory never says what the disk does not. Caller holds mu.
func (s *server) commit(w http.ResponseWriter, login string, old, p *person) {
	s.people[login] = p
	if len(p.Keys) == 0 {
		delete(s.people, login)
	}
	err := s.save()
	if err != nil {
		s.people[login] = old
		if old == nil {
			delete(s.people, login)
		}
		log.Printf("save keys: %v", err)
		http.Error(w, "could not save", http.StatusInternalServerError)
		return
	}
	writeJSON(w, p)
}

func (s *server) save() error {
	b, err := json.MarshalIndent(s.sorted(), "", "\t")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(s.dir, "keys.json"), b)
}

// writeAtomic never leaves a half-written file behind: a short day key
// would be served as a valid one.
func writeAtomic(path string, b []byte) error {
	tmp := path + ".tmp"
	err := os.WriteFile(tmp, b, 0o600)
	if err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (s *server) today() int64 {
	return s.now().Unix() / 86400
}

func (s *server) handleToday(w http.ResponseWriter, _ *http.Request) {
	s.serveDay(w, s.today())
}

func (s *server) handleDay(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.ParseInt(r.PathValue("n"), 10, 64)
	if err != nil {
		http.Error(w, "bad day", http.StatusBadRequest)
		return
	}
	s.serveDay(w, n)
}

// serveDay hands out the day key, creating today's on first use and
// deleting every key older than the keep window. Deleting is the whole
// point: an envelope sealed with a forgotten key can never be opened.
func (s *server) serveDay(w http.ResponseWriter, n int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	today := s.today()
	s.forget(today - s.keep)
	switch {
	case n > today:
		http.Error(w, "day not yet", http.StatusNotFound)
		return
	case n <= today-s.keep:
		http.Error(w, "expired", http.StatusGone)
		return
	}
	path := filepath.Join(s.dir, "days", strconv.FormatInt(n, 10))
	key, err := os.ReadFile(path) // #nosec G304 -- n is an integer under our days directory
	if err == nil && len(key) != 32 {
		err = fmt.Errorf("day key file has %d bytes", len(key))
	}
	if err != nil && n == today {
		key = make([]byte, 32)
		_, err = rand.Read(key)
		if err == nil {
			err = writeAtomic(path, key)
		}
	}
	if errors.Is(err, os.ErrNotExist) {
		http.Error(w, "expired", http.StatusGone)
		return
	}
	if err != nil {
		log.Printf("day key %d: %v", n, err)
		http.Error(w, "day key unavailable", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"day": n, "key": base64.RawURLEncoding.EncodeToString(key)})
}

func (s *server) forget(upTo int64) {
	entries, err := os.ReadDir(filepath.Join(s.dir, "days"))
	if err != nil {
		log.Printf("day keys: %v", err)
		return
	}
	for _, e := range entries {
		n, err := strconv.ParseInt(e.Name(), 10, 64)
		if err != nil || n > upTo {
			continue
		}
		err = os.Remove(filepath.Join(s.dir, "days", e.Name())) // #nosec G703 -- e.Name() parsed as an integer above
		if err != nil {
			log.Printf("forget day key %d: %v", n, err)
		}
	}
}
