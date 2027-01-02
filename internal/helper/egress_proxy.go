// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// egressProxy pins restic's S3 connections to checked addresses (servernest.io#281).
//
// restic has no option to connect to a given address while still checking the TLS certificate
// for the storage's name. It does honour HTTPS_PROXY, so for each restic run the helper starts this
// proxy on 127.0.0.1 and points restic at it. restic then asks for a tunnel ("CONNECT host:443"),
// TLS still runs end to end between restic and the storage, and the proxy:
//   - only accepts the storage's own name and port (and the bucket's virtual-host name,
//     <bucket>.<endpoint>, which S3 clients use for AWS, plus AWS's regional and dual-stack names
//     for an amazonaws.com endpoint, see s3ProxyNames), nothing else;
//   - reads at most egressProxyMaxHead bytes of request head, within egressProxyHeadTimeout,
//     before anything else, so a local user can't make the root helper hold a huge request;
//   - looks each of those names up once per run, checks every address (egressCheck) and always
//     connects to that same checked address, so DNS rebinding can't move it;
//   - asks for a random per-run password (in restic's environment, readable by root only), so
//     another local user can't use it while it runs;
//   - stops with the restic run.
type egressProxy struct {
	e            *AppEnv
	ln           net.Listener
	auth         string // the expected Proxy-Authorization value
	url          string // http://servernest:<password>@127.0.0.1:<port>, for restic's environment only
	port         int    // the storage's port
	allowPrivate bool
	names        map[string]bool // lower-case names restic may ask for

	mu     sync.Mutex
	pinned map[string]netip.Addr // name -> the one checked address
	conns  map[net.Conn]bool
	closed bool
	wg     sync.WaitGroup
	ctx    context.Context
	cancel context.CancelFunc
}

const (
	egressProxyUser        = "servernest"
	egressProxyHeadTimeout = 5 * time.Second
	egressProxyMaxHead     = 8 << 10 // a CONNECT head is a few hundred bytes
	egressProxyDialTimeout = 15 * time.Second
	egressProxyMaxConns    = 64
)

// startEgressProxy checks the S3 endpoint and starts the proxy for one restic run. It returns nil
// (and no error) for an http:// endpoint: validEndpoint allows plain http only to an RFC 1918 or
// unique-local IP address (never a name, loopback or metadata), which needs no lookup and is checked
// here again with egressCheck.
func (e *AppEnv) startEgressProxy(ctx context.Context, c backupConfig) (*egressProxy, error) {
	if err := validEndpoint(c.Endpoint, c.allowPrivate()); err != nil {
		return nil, err
	}
	u, err := url.Parse(c.Endpoint)
	if err != nil || u.Hostname() == "" {
		return nil, errors.New("the storage address on the server is damaged")
	}
	host := strings.ToLower(u.Hostname())
	def := 443
	if u.Scheme == "http" {
		def = 80
	}
	port, ok := egressPort(u.Port(), def)
	if !ok {
		return nil, errors.New("the storage address on the server is damaged")
	}
	// S3 storage may be on a private network only when the customer ticked it (servernest.io#524);
	// never on this server, link-local or metadata.
	addr, err := e.egressResolve(ctx, host, c.allowPrivate())
	if err != nil {
		return nil, egressMessage(host, "storage", err)
	}
	if u.Scheme == "http" {
		if _, lerr := netip.ParseAddr(host); lerr != nil {
			return nil, errors.New("use https for storage on the internet")
		}
		return nil, nil
	}
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		return nil, err
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	pctx, cancel := context.WithCancel(ctx)
	p := &egressProxy{e: e, ln: ln, port: port, allowPrivate: c.allowPrivate(),
		auth:   "Basic " + base64.StdEncoding.EncodeToString([]byte(egressProxyUser+":"+hex.EncodeToString(token))),
		names:  map[string]bool{},
		pinned: map[string]netip.Addr{host: addr},
		conns:  map[net.Conn]bool{}, ctx: pctx, cancel: cancel}
	for _, n := range s3ProxyNames(host, c.Bucket, c.Region) {
		p.names[n] = true
	}
	p.url = "http://" + egressProxyUser + ":" + hex.EncodeToString(token) + "@" + ln.Addr().String()
	p.wg.Add(1)
	go p.serve()
	go func() { <-pctx.Done(); p.Close() }() // the run's context ends: stop too
	return p, nil
}

// s3ProxyNames are the names restic may ask the proxy for, all lower case: the endpoint itself;
// for a DNS name also <bucket>.<endpoint> (virtual-host style); and for an AWS endpoint
// (*.amazonaws.com, *.amazonaws.com.cn) the regional and dual-stack names minio-go rewrites to, with and without the
// bucket. Each is still looked up and checked (egressCheck) before the proxy connects to it.
func s3ProxyNames(host, bucket, region string) []string {
	host = strings.ToLower(host)
	names := []string{host}
	if _, err := netip.ParseAddr(host); err == nil {
		return names // an IP address: path style only, nothing to add
	}
	vhost := bucketRe.MatchString(bucket) && !strings.Contains(bucket, ".")
	if vhost {
		names = append(names, bucket+"."+host)
	}
	// Like minio-go's getS3Endpoint: s3.<region> and s3.dualstack.<region> under the endpoint's
	// AWS domain (amazonaws.com, or amazonaws.com.cn for the China regions).
	domain := ""
	switch {
	case strings.HasSuffix(host, ".amazonaws.com"):
		domain = ".amazonaws.com"
	case strings.HasSuffix(host, ".amazonaws.com.cn"):
		domain = ".amazonaws.com.cn"
	}
	if domain == "" || region == "" || !regionRe.MatchString(region) {
		return names
	}
	for _, aws := range []string{"s3." + region + domain, "s3.dualstack." + region + domain} {
		if aws == host {
			continue // the endpoint was already regional
		}
		names = append(names, aws)
		if vhost {
			names = append(names, bucket+"."+aws)
		}
	}
	return names
}

// Env sends restic's HTTPS and plain HTTP traffic through the proxy (which only tunnels CONNECT
// to the allowed names, so nothing can go direct). It holds the per-run password: pass it only in
// restic's environment, never in argv or a log.
func (p *egressProxy) Env() []string {
	if p == nil {
		return nil
	}
	return []string{"HTTPS_PROXY=" + p.url, "HTTP_PROXY=" + p.url, "NO_PROXY="}
}

// Close stops the proxy and every tunnel it holds, and waits for them.
func (p *egressProxy) Close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		for c := range p.conns {
			_ = c.Close()
		}
	}
	p.mu.Unlock()
	p.cancel()
	_ = p.ln.Close()
	p.wg.Wait()
}

// track adds or removes a connection; it refuses new ones once closed or full.
func (p *egressProxy) track(c net.Conn, add bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !add {
		delete(p.conns, c)
		return true
	}
	if p.closed || len(p.conns) >= egressProxyMaxConns {
		return false
	}
	p.conns[c] = true
	return true
}

func (p *egressProxy) serve() {
	defer p.wg.Done()
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		if !p.track(c, true) {
			_ = c.Close()
			continue
		}
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			defer p.track(c, false)
			defer c.Close()
			p.handle(c)
		}()
	}
}

// pin returns the checked address for a name restic may ask for, looking it up once per run.
func (p *egressProxy) pin(host string) (netip.Addr, error) {
	p.mu.Lock()
	a, ok := p.pinned[host]
	p.mu.Unlock()
	if ok {
		return a, nil
	}
	a, err := p.e.egressResolve(p.ctx, host, p.allowPrivate)
	if err != nil {
		return netip.Addr{}, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if old, ok := p.pinned[host]; ok {
		return old, nil // another tunnel pinned it first; keep one address per run
	}
	p.pinned[host] = a
	return a, nil
}

func proxyReply(c net.Conn, status int) {
	_, _ = io.WriteString(c, "HTTP/1.1 "+strconv.Itoa(status)+" "+http.StatusText(status)+"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}

func (p *egressProxy) handle(c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(egressProxyHeadTimeout))
	// The head is read through a limit, before the password is checked: whoever connects can make
	// the helper read at most egressProxyMaxHead bytes.
	head := &io.LimitedReader{R: c, N: egressProxyMaxHead}
	br := bufio.NewReaderSize(head, 4096)
	req, err := http.ReadRequest(br)
	if err != nil {
		if head.N <= 0 {
			proxyReply(c, http.StatusRequestHeaderFieldsTooLarge)
		}
		return
	}
	if subtle.ConstantTimeCompare([]byte(req.Header.Get("Proxy-Authorization")), []byte(p.auth)) != 1 {
		proxyReply(c, http.StatusProxyAuthRequired)
		return
	}
	if req.Method != http.MethodConnect {
		proxyReply(c, http.StatusMethodNotAllowed)
		return
	}
	host, portText, err := net.SplitHostPort(req.Host)
	host = strings.ToLower(host)
	port, ok := egressPort(portText, 0)
	if err != nil || !ok || port != p.port || !p.names[host] {
		proxyReply(c, http.StatusForbidden)
		return
	}
	addr, err := p.pin(host)
	if err != nil {
		proxyReply(c, http.StatusForbidden)
		return
	}
	if p.e.Dial == nil {
		proxyReply(c, http.StatusBadGateway)
		return
	}
	dctx, cancel := context.WithTimeout(p.ctx, egressProxyDialTimeout)
	up, err := p.e.Dial(dctx, "tcp", netip.AddrPortFrom(addr, uint16(port)).String()) // #nosec G115 -- validPort checked 1..65535
	cancel()
	if err != nil {
		proxyReply(c, http.StatusBadGateway)
		return
	}
	if !p.track(up, true) {
		_ = up.Close()
		return
	}
	defer p.track(up, false)
	defer up.Close()
	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	// Bytes the client sent right after the request (the TLS hello) may already be in br; the
	// rest comes straight from the connection, no longer through the head limit.
	early, _ := br.Peek(br.Buffered())
	client := io.MultiReader(bytes.NewReader(append([]byte(nil), early...)), c)
	// When either side ends, close both: TLS ends with its own close message, so nothing needs a
	// half-open tunnel, and no copy can outlive the run.
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, client); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
	<-done
	_ = up.Close()
	_ = c.Close()
	<-done
}
