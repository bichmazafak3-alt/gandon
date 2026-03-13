package proxy

import (
	"bufio"
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"gandon/internal/altscanner"
	"gandon/internal/blacklist"
	"gandon/internal/doh"
	"gandon/internal/dpi"
)

type Server struct {
	httpServer *http.Server
	blacklist  *blacklist.Manager
	dpi        *dpi.Handler
	doh        *doh.Client
	scanner    *altscanner.Scanner
}

func New(listen string, bl *blacklist.Manager, d *dpi.Handler, dh *doh.Client, s *altscanner.Scanner) *Server {
	ps := &Server{blacklist: bl, dpi: d, doh: dh, scanner: s}
	mux := http.NewServeMux()
	mux.HandleFunc("/", ps.handle)
	mux.HandleFunc("/alts", ps.handleAlts)
	ps.httpServer = &http.Server{Addr: listen, Handler: mux}
	return ps
}

func (s *Server) ListenAndServe() error {
	log.Printf("proxy listening on %s", s.httpServer.Addr)
	return s.httpServer.ListenAndServe()
}

func (s *Server) Shutdown(ctx context.Context) error {
	return s.httpServer.Shutdown(ctx)
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		s.tunnel(w, r)
		return
	}
	if s.blacklist.Contains(r.Host) {
		s.forwardHTTPByChunks(w, r)
		return
	}
	simpleForward(w, r)
}

func (s *Server) handleAlts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "only GET", http.StatusMethodNotAllowed)
		return
	}
	list := strings.Split(r.URL.Query().Get("candidates"), ",")
	if len(list) == 0 || list[0] == "" {
		http.Error(w, "provide candidates=host:port,...", http.StatusBadRequest)
		return
	}
	results := s.scanner.Scan(r.Context(), list)
	for _, c := range results {
		_, _ = io.WriteString(w, c.Address+" alive="+boolString(c.Alive)+" latency="+c.Latency.String()+" err="+c.Err+"\n")
	}
}

func (s *Server) tunnel(w http.ResponseWriter, r *http.Request) {
	target := r.Host
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	dialTarget := target
	if s.blacklist.Contains(target) {
		host := stripPort(target)
		if ips, err := s.doh.ResolveA(r.Context(), host); err == nil && len(ips) > 0 {
			dialTarget = net.JoinHostPort(ips[0].String(), portPart(target))
		}
	}

	serverConn, err := net.DialTimeout("tcp", dialTarget, 5*time.Second)
	if err != nil {
		_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer serverConn.Close()
	_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
	go io.Copy(serverConn, clientConn)
	_, _ = io.Copy(clientConn, serverConn)
}

func (s *Server) forwardHTTPByChunks(w http.ResponseWriter, r *http.Request) {
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	if outReq.URL.Scheme == "" {
		outReq.URL.Scheme = "http"
	}
	if outReq.URL.Host == "" {
		outReq.URL.Host = r.Host
	}

	conn, err := net.DialTimeout("tcp", outReq.URL.Host, 5*time.Second)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer conn.Close()

	var buf strings.Builder
	_ = outReq.Write(&buf)
	chunks := s.dpi.TransformHTTPRequest([]byte(buf.String()))
	if err := dpi.SendChunks(conn, chunks); err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), outReq)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	copyHeader(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func simpleForward(w http.ResponseWriter, r *http.Request) {
	transport := http.DefaultTransport
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	if outReq.URL.Scheme == "" {
		outReq.URL.Scheme = "http"
	}
	if outReq.URL.Host == "" {
		outReq.URL.Host = r.Host
	}
	resp, err := transport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	copyHeader(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func copyHeader(dst, src http.Header) {
	for k, vv := range src {
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func stripPort(h string) string {
	if i := strings.LastIndex(h, ":"); i > 0 {
		return h[:i]
	}
	return h
}

func portPart(h string) string {
	if i := strings.LastIndex(h, ":"); i > 0 {
		return h[i+1:]
	}
	return "443"
}

func boolString(v bool) string {
	if v {
		return "true"
	}
	return "false"
}
