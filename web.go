package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"reflect"
	"strings"
	"time"
)

// serveWeb runs the interface in a browser instead of a native window. It
// listens on loopback only and requires a per-run token on every API call,
// so other local pages and hosts cannot drive the capture engine.
func serveWeb(app *App, dist fs.FS, addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("web mode only listens on loopback addresses, not %q", host)
	}
	h, _, err := newWebHandler(app, dist)
	if err != nil {
		return err
	}
	app.startup(context.Background())

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	log.Printf("NexNetwork interface at http://%s/", ln.Addr())
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	return srv.Serve(ln)
}

// newWebHandler serves the interface and the /api/<Method> bridge. It
// returns the per-run token the page must send with every API call.
func newWebHandler(app *App, dist fs.FS) (http.Handler, string, error) {
	tok := make([]byte, 16)
	if _, err := rand.Read(tok); err != nil {
		return nil, "", err
	}
	token := hex.EncodeToString(tok)
	index, err := fs.ReadFile(dist, "index.html")
	if err != nil {
		return nil, "", err
	}
	cfg, _ := json.Marshal(map[string]string{"token": token})
	page := strings.Replace(string(index), "</head>", "<script>window.__NEX_WEB__="+string(cfg)+"</script>\n</head>", 1)

	mux := http.NewServeMux()
	static := http.FileServer(http.FS(dist))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, page)
			return
		}
		static.ServeHTTP(w, r)
	})
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Nex-Token")), []byte(token)) != 1 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/api/")
		result, err := callMethod(app, name, http.MaxBytesReader(w, r.Body, 4<<20))
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if err != nil {
			json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"result": result})
	})
	return loopbackOnly(mux), token, nil
}

// loopbackOnly rejects requests whose Host header is not a loopback name,
// which blocks DNS-rebinding pages from reaching the API.
func loopbackOnly(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if hh, _, err := net.SplitHostPort(host); err == nil {
			host = hh
		}
		host = strings.Trim(host, "[]")
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		h.ServeHTTP(w, r)
	})
}

var errorType = reflect.TypeOf((*error)(nil)).Elem()

// callMethod invokes an exported App method with JSON-array arguments, the
// same calling convention the desktop bridge uses.
func callMethod(app *App, name string, body io.Reader) (any, error) {
	m := reflect.ValueOf(app).MethodByName(name)
	if name == "" || !m.IsValid() {
		return nil, fmt.Errorf("unknown method %q", name)
	}
	var raw []json.RawMessage
	if err := json.NewDecoder(body).Decode(&raw); err != nil && err != io.EOF {
		return nil, fmt.Errorf("bad arguments: %w", err)
	}
	t := m.Type()
	if len(raw) != t.NumIn() {
		return nil, fmt.Errorf("%s takes %d arguments, got %d", name, t.NumIn(), len(raw))
	}
	in := make([]reflect.Value, len(raw))
	for i, r := range raw {
		v := reflect.New(t.In(i))
		if err := json.Unmarshal(r, v.Interface()); err != nil {
			return nil, fmt.Errorf("argument %d: %w", i+1, err)
		}
		in[i] = v.Elem()
	}
	out := m.Call(in)
	if n := len(out); n > 0 && t.Out(n-1) == errorType {
		if err, _ := out[n-1].Interface().(error); err != nil {
			return nil, err
		}
		out = out[:n-1]
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out[0].Interface(), nil
}
