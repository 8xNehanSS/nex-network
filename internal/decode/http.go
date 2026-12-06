package decode

import (
	"bytes"
	"encoding/base64"
	"strconv"
	"strings"
)

// HTTPInfo holds the start line and selected headers of an HTTP/1.x message.
type HTTPInfo struct {
	Request     bool
	Method      string
	Path        string
	Version     string
	Status      int
	Reason      string
	Host        string
	UserAgent   string
	ContentType string
	Server      string
	Headers     []string
	BasicUser   string // user name from an Authorization: Basic header
}

var httpMethods = [][]byte{
	[]byte("GET "), []byte("POST "), []byte("PUT "), []byte("HEAD "), []byte("DELETE "),
	[]byte("OPTIONS "), []byte("PATCH "), []byte("CONNECT "), []byte("TRACE "),
}

// LooksLikeHTTP reports whether b starts with an HTTP/1.x request or response.
func LooksLikeHTTP(b []byte) bool {
	if bytes.HasPrefix(b, []byte("HTTP/1.")) {
		return true
	}
	for _, m := range httpMethods {
		if bytes.HasPrefix(b, m) {
			return true
		}
	}
	return false
}

// ParseHTTP parses the head of an HTTP/1.x message.
func ParseHTTP(b []byte) *HTTPInfo {
	if !LooksLikeHTTP(b) {
		return nil
	}
	head := b
	if i := bytes.Index(b, []byte("\r\n\r\n")); i >= 0 {
		head = b[:i]
	}
	if len(head) > 8192 {
		head = head[:8192]
	}
	lines := strings.Split(string(head), "\r\n")
	h := &HTTPInfo{}
	start := strings.SplitN(lines[0], " ", 3)
	if strings.HasPrefix(lines[0], "HTTP/") {
		h.Version = start[0]
		if len(start) > 1 {
			h.Status, _ = strconv.Atoi(start[1])
		}
		if len(start) > 2 {
			h.Reason = start[2]
		}
	} else {
		h.Request = true
		h.Method = start[0]
		if len(start) > 1 {
			h.Path = start[1]
		}
		if len(start) > 2 {
			h.Version = start[2]
		}
	}
	for _, l := range lines[1:] {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "host":
			h.Host = v
		case "user-agent":
			h.UserAgent = v
		case "content-type":
			h.ContentType = v
		case "server":
			h.Server = v
		case "authorization", "proxy-authorization":
			if scheme, cred, ok := strings.Cut(v, " "); ok && strings.EqualFold(scheme, "basic") {
				if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cred)); err == nil {
					user, _, _ := strings.Cut(string(raw), ":")
					h.BasicUser = user
					if h.BasicUser == "" {
						h.BasicUser = "(empty)"
					}
				}
				l = k + ": Basic ********"
			}
		}
		if len(h.Headers) < 40 {
			h.Headers = append(h.Headers, l)
		}
	}
	return h
}

// Summary renders the info column for an HTTP packet.
func (h *HTTPInfo) Summary() string {
	if h.Request {
		p := h.Path
		if len(p) > 120 {
			p = p[:120] + "…"
		}
		s := h.Method + " " + p + " " + h.Version
		if h.Host != "" {
			s += "  Host: " + h.Host
		}
		return s
	}
	return strings.TrimSpace(h.Version + " " + strconv.Itoa(h.Status) + " " + h.Reason)
}
