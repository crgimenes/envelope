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
Listen on loopback only and put an identity-injecting proxy in front
(tailscale serve): the user header is trusted as is.

flags:
`

const example = `
endpoints:
  GET  /               the page
  GET  /api/me         {"login","name","today","keep"}, identity from the proxy
  GET  /api/keys       [{"login","name","keys":[b64url]}]
  POST /api/keys       {"key":b64url} registers a key for the caller
  GET  /api/day        {"day","key"} for today (UTC)
  GET  /api/day/{n}    {"day","key"}, 410 once forgotten

example:
  envelope -addr 127.0.0.1:8378 -rpid example.ts.net &
  tailscale serve --bg --https=8443 http://127.0.0.1:8378
`

// maxKeysPerUser bounds envelope size: every envelope carries one slot per
// recipient key. The oldest key goes first.
const maxKeysPerUser = 8

type person struct {
	Login string   `json:"login"`
	Name  string   `json:"name"`
	Keys  []string `json:"keys"`
}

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
	defaultDir := "envelope-data"
	cfg, err := os.UserConfigDir()
	if err == nil {
		defaultDir = filepath.Join(cfg, "envelope")
	}
	addr := flag.String("addr", "127.0.0.1:8378", "listen address")
	dir := flag.String("data", defaultDir, "directory for keys.json and day keys")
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

	s, err := newServer(*dir, *keep, *rpid, *userHeader, *nameHeader)
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{
		Addr:              *addr,
		Handler:           s.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("envelope on %s, data in %s", *addr, *dir)
	log.Fatal(srv.ListenAndServe())
}

func newServer(dir string, keep int64, rpid, userHeader, nameHeader string) (*server, error) {
	if keep < 1 {
		return nil, errors.New("-keep must be at least 1")
	}
	err := os.MkdirAll(filepath.Join(dir, "days"), 0o700)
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
	b, err := os.ReadFile(filepath.Join(dir, "keys.json")) // #nosec G304 -- dir is the operator's -data flag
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
		s.people[p.Login] = p
	}
	return s, nil
}

var inlineRe = regexp.MustCompile(`(?s)<(script|style)>(.*?)</(?:script|style)>`)

// buildPage fills the RP ID and derives a CSP that allows exactly the
// inline script and style of the page, nothing loaded from elsewhere.
func buildPage(rpid string) ([]byte, string) {
	page := strings.Replace(indexHTML, "{{RPID}}", html.EscapeString(rpid), 1)
	src := map[string][]string{}
	for _, m := range inlineRe.FindAllStringSubmatch(page, -1) {
		sum := sha256.Sum256([]byte(m[2]))
		src[m[1]] = append(src[m[1]], "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'")
	}
	csp := "default-src 'none'; script-src " + strings.Join(src["script"], " ") +
		"; style-src " + strings.Join(src["style"], " ") +
		"; img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
	return []byte(page), csp
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.handlePage)
	mux.HandleFunc("GET /api/me", s.handleMe)
	mux.HandleFunc("GET /api/keys", s.handleKeys)
	mux.HandleFunc("POST /api/keys", s.handleAddKey)
	mux.HandleFunc("GET /api/day", s.handleToday)
	mux.HandleFunc("GET /api/day/{n}", s.handleDay)
	return mux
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
	s.mu.Lock()
	list := s.sorted()
	s.mu.Unlock()
	writeJSON(w, list)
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
	var in struct {
		Key string `json:"key"`
	}
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	raw, err := base64.RawURLEncoding.DecodeString(in.Key)
	if err != nil || len(raw) != 32 {
		http.Error(w, "key must be 32 bytes, base64url", http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.people[login]
	if p == nil {
		p = &person{Login: login}
		s.people[login] = p
	}
	p.Name = name
	p.Keys = slices.DeleteFunc(p.Keys, func(k string) bool { return k == in.Key })
	p.Keys = append(p.Keys, in.Key)
	if len(p.Keys) > maxKeysPerUser {
		p.Keys = p.Keys[len(p.Keys)-maxKeysPerUser:]
	}
	err = s.save()
	if err != nil {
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
	tmp := filepath.Join(s.dir, "keys.json.tmp")
	err = os.WriteFile(tmp, b, 0o600)
	if err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(s.dir, "keys.json"))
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
	if errors.Is(err, os.ErrNotExist) && n == today {
		key = make([]byte, 32)
		_, err = rand.Read(key)
		if err == nil {
			err = os.WriteFile(path, key, 0o600)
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
		err = os.Remove(filepath.Join(s.dir, "days", e.Name()))
		if err != nil {
			log.Printf("forget day key %d: %v", n, err)
		}
	}
}
