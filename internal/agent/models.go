// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"
)

// AI model servers on this machine (#167): Ollama, vLLM and llama.cpp's llama-server, read over localhost HTTP.
//
// Cheap and careful (owner rule):
//   - Only ports where something listens are asked, found in /proc/net/tcp (no connection to find out).
//   - A port is trusted only when the answer proves what it is: Ollama's exact "Ollama is running", vLLM's
//     "vllm:" metrics, llama.cpp's owned_by "llamacpp". Anything else on 8000 or 8080 (often a customer's
//     own app) is remembered as "not a model server" and left alone for an hour.
//   - GET only, no credentials, 2 s per request, size limits. Nothing is sent on servers without one.
//   - Never read: llama.cpp /slots and /props, vLLM /v1/responses, Ollama /api/usage (prompts, outputs,
//     account data). Metric label values are not kept either (see promSums).

type modelInfo struct {
	Name    string `json:"name"`
	SizeMB  *int64 `json:"size_mb,omitempty"`
	VRAMMB  *int64 `json:"vram_mb,omitempty"`
	Context *int64 `json:"context,omitempty"`
}

// modelServer is one server as sent to the dashboard. Rates are per second over the last minute.
type modelServer struct {
	Kind      string      `json:"kind"` // ollama, vllm, llamacpp
	Port      int         `json:"port"`
	Up        bool        `json:"up"`
	Locked    bool        `json:"locked,omitempty"` // asks for an API key: we only know it is there
	Version   string      `json:"version,omitempty"`
	Models    []modelInfo `json:"models"`
	Running   *float64    `json:"running,omitempty"`
	Waiting   *float64    `json:"waiting,omitempty"`
	TokensPS  *float64    `json:"tokens_per_s,omitempty"` // generated
	PromptPS  *float64    `json:"prompt_per_s,omitempty"`
	Finished  *float64    `json:"finished,omitempty"` // requests finished in the last minute
	Errors    *float64    `json:"errors,omitempty"`   // of those, failed or aborted (vLLM only)
	KVCachePc *float64    `json:"kv_cache_pct,omitempty"`
	Metrics   bool        `json:"metrics"` // false: llama.cpp started without --metrics
}

var modelPorts = map[int][]string{11434: {"ollama"}, 8000: {"vllm"}, 9931: {"llamacpp"}, 8080: {"llamacpp"}}

const (
	modelTimeout     = 2 * time.Second
	modelNotOurs     = time.Hour        // a port that answered as something else
	modelForgetAfter = 24 * time.Hour   // a server gone that long is no longer reported as down
	modelLookEvery   = 10 * time.Minute // how often to look for new model servers (reads /proc/net/tcp)
	maxModels        = 32
	modelBodyMax     = 4 << 20
)

type counterAt struct {
	v  float64
	at time.Time
}

type knownServer struct {
	kind     string
	host     string // "127.0.0.1" or "[::1]"
	lastUp   time.Time
	counters map[string]counterAt
}

type modelReader struct {
	now      func() time.Time
	open     func(string) (io.ReadCloser, error)
	get      func(ctx context.Context, url string, limit int64) (int, []byte, error)
	known    map[int]*knownServer
	notOurs  map[int]time.Time
	lookedAt time.Time // last look for new servers
}

func newModelReader() *modelReader {
	return &modelReader{now: time.Now, open: openFile, get: localGet, known: map[int]*knownServer{}, notOurs: map[int]time.Time{}}
}

// read returns the model servers on this machine, or nil when there are none (nothing is sent then).
func (m *modelReader) read() []modelServer {
	if m == nil {
		return nil
	}
	now := m.now()
	// Look for new servers only every 10 minutes: /proc/net/tcp lists every connection, which is large on a
	// busy web server. Known servers are asked directly each minute; a refused connection means "down".
	if m.lookedAt.IsZero() || now.Sub(m.lookedAt) >= modelLookEvery {
		m.lookedAt = now
		m.discover(now)
	}
	if len(m.known) == 0 {
		return nil
	}
	ports := make([]int, 0, len(m.known))
	for p := range m.known {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	var out []modelServer
	for _, p := range ports {
		k := m.known[p]
		s := m.sample(p, k, now)
		if s.Up {
			k.lastUp = now
		} else if now.Sub(k.lastUp) > modelForgetAfter {
			delete(m.known, p) // gone for a day: no longer reported as down
			continue
		}
		out = append(out, s)
	}
	return out
}

// discover identifies model servers on listening ports we don't know yet.
func (m *modelReader) discover(now time.Time) {
	ports := make([]int, 0, len(modelPorts))
	for p := range modelPorts {
		if m.known[p] == nil {
			ports = append(ports, p)
		}
	}
	if len(ports) == 0 {
		return
	}
	sort.Ints(ports)
	listening := listeningPorts(m.open, ports)
	for _, p := range ports {
		if !listening[p] {
			continue
		}
		if t, ok := m.notOurs[p]; ok && now.Sub(t) < modelNotOurs {
			continue
		}
		k := m.identify(p)
		if k == nil {
			m.notOurs[p] = now
			continue
		}
		delete(m.notOurs, p)
		k.lastUp = now
		m.known[p] = k
	}
}

// identify asks a listening port what it is, and only believes a server-specific answer.
func (m *modelReader) identify(p int) *knownServer {
	for _, host := range []string{"127.0.0.1", "[::1]"} {
		base := fmt.Sprintf("http://%s:%d", host, p)
		for _, kind := range modelPorts[p] {
			if ok := m.is(kind, base); ok {
				return &knownServer{kind: kind, host: host, counters: map[string]counterAt{}}
			}
		}
	}
	return nil
}

func (m *modelReader) is(kind, base string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), modelTimeout)
	defer cancel()
	switch kind {
	case "ollama":
		code, b, err := m.get(ctx, base+"/", 1024)
		return err == nil && code == 200 && strings.TrimSpace(string(b)) == "Ollama is running"
	case "vllm":
		code, b, err := m.get(ctx, base+"/metrics", modelBodyMax)
		return err == nil && code == 200 && strings.Contains(string(b), "\nvllm:")
	case "llamacpp":
		// Only a model list that says llamacpp counts. A server locked with an API key can't be told apart
		// from another app with a {"status":"ok"} health page, so it is left alone.
		code, b, err := m.get(ctx, base+"/v1/models", 1<<20)
		return err == nil && code == 200 && strings.Contains(string(b), `"owned_by":"llamacpp"`)
	}
	return false
}

func (m *modelReader) sample(p int, k *knownServer, now time.Time) modelServer {
	s := modelServer{Kind: k.kind, Port: p, Models: []modelInfo{}}
	base := fmt.Sprintf("http://%s:%d", k.host, p)
	ctx, cancel := context.WithTimeout(context.Background(), 3*modelTimeout)
	defer cancel()
	switch k.kind {
	case "ollama":
		m.ollama(ctx, base, &s)
	case "vllm":
		m.vllm(ctx, base, k, now, &s)
	case "llamacpp":
		m.llamacpp(ctx, base, k, now, &s)
	}
	return s
}

func (m *modelReader) ollama(ctx context.Context, base string, s *modelServer) {
	code, b, err := m.get(ctx, base+"/api/ps", 1<<20)
	if err != nil || code != 200 {
		return
	}
	var ps struct {
		Models []struct {
			Name          string `json:"name"`
			Size          int64  `json:"size"`
			SizeVRAM      int64  `json:"size_vram"`
			ContextLength int64  `json:"context_length"`
		} `json:"models"`
	}
	if json.Unmarshal(b, &ps) != nil {
		return
	}
	s.Up = true
	for _, x := range ps.Models {
		if len(s.Models) >= maxModels {
			break
		}
		s.Models = append(s.Models, modelInfo{Name: clip(x.Name, 128), SizeMB: mbPtr(x.Size), VRAMMB: mbPtr(x.SizeVRAM), Context: posPtr(x.ContextLength)})
	}
	if code, b, err := m.get(ctx, base+"/api/version", 1024); err == nil && code == 200 {
		var v struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(b, &v) == nil {
			s.Version = clip(v.Version, 32)
		}
	}
}

func (m *modelReader) vllm(ctx context.Context, base string, k *knownServer, now time.Time, s *modelServer) {
	code, b, err := m.get(ctx, base+"/metrics", modelBodyMax)
	if err != nil || code != 200 {
		return
	}
	s.Up, s.Metrics = true, true
	text := string(b)
	v := promSums(text, map[string]bool{"vllm:num_requests_running": true, "vllm:num_requests_waiting": true, "vllm:generation_tokens_total": true,
		"vllm:prompt_tokens_total": true, "vllm:request_success_total": true, "vllm:kv_cache_usage_perc": true, "vllm:gpu_cache_usage_perc": true})
	s.Running, s.Waiting = gauge(v, "vllm:num_requests_running"), gauge(v, "vllm:num_requests_waiting")
	if kv := gauge(v, "vllm:kv_cache_usage_perc"); kv != nil {
		s.KVCachePc = pct(*kv)
	} else if kv := gauge(v, "vllm:gpu_cache_usage_perc"); kv != nil { // the name before vLLM 0.11
		s.KVCachePc = pct(*kv)
	}
	s.TokensPS = k.rate("gen", v, "vllm:generation_tokens_total", now, true)
	s.PromptPS = k.rate("prompt", v, "vllm:prompt_tokens_total", now, true)
	s.Finished = k.rate("done", v, "vllm:request_success_total", now, false)
	// Failed requests: finished with reason "error" or "abort" (vLLM has no separate failure counter).
	e, okE := promSumWhere(text, "vllm:request_success_total", `finished_reason="error"`)
	a, okA := promSumWhere(text, "vllm:request_success_total", `finished_reason="abort"`)
	if okE || okA {
		s.Errors = k.rate("err", map[string]float64{"x": e + a}, "x", now, false)
	}
	if code, b, err := m.get(ctx, base+"/v1/models", 1<<20); err == nil {
		if code == 401 {
			s.Locked = true
		} else if code == 200 {
			s.Models = openAIModels(b, false)
		}
	}
	if code, b, err := m.get(ctx, base+"/version", 1024); err == nil && code == 200 {
		var ver struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(b, &ver) == nil {
			s.Version = clip(ver.Version, 32)
		}
	}
}

func (m *modelReader) llamacpp(ctx context.Context, base string, k *knownServer, now time.Time, s *modelServer) {
	code, _, err := m.get(ctx, base+"/health", 4096)
	if err != nil || (code != 200 && code != 503) {
		return
	}
	s.Up = code == 200
	if code, b, err := m.get(ctx, base+"/v1/models", 1<<20); err == nil {
		if code == 401 {
			s.Locked = true
		} else if code == 200 {
			s.Models = openAIModels(b, true)
		}
	}
	code, b, err := m.get(ctx, base+"/metrics", modelBodyMax)
	if err != nil || code != 200 || !strings.Contains(string(b), "llamacpp:") {
		return // started without --metrics (or locked): only up and models
	}
	s.Metrics = true
	v := promSums(string(b), map[string]bool{"llamacpp:requests_processing": true, "llamacpp:requests_deferred": true,
		"llamacpp:tokens_predicted_total": true, "llamacpp:prompt_tokens_total": true})
	s.Running, s.Waiting = gauge(v, "llamacpp:requests_processing"), gauge(v, "llamacpp:requests_deferred")
	s.TokensPS = k.rate("gen", v, "llamacpp:tokens_predicted_total", now, true)
	s.PromptPS = k.rate("prompt", v, "llamacpp:prompt_tokens_total", now, true)
}

// rate turns a counter into a per-second rate (perSecond) or a count over the period since the last sample.
// The first sample and counter resets (a restarted server) give no number, not a wrong one.
func (k *knownServer) rate(key string, v map[string]float64, name string, now time.Time, perSecond bool) *float64 {
	cur, ok := v[name]
	if !ok {
		return nil
	}
	prev, had := k.counters[key]
	k.counters[key] = counterAt{v: cur, at: now}
	secs := now.Sub(prev.at).Seconds()
	if !had || secs <= 0 || cur < prev.v {
		return nil
	}
	r := cur - prev.v
	if perSecond {
		r /= secs
	}
	r = float64(int64(r*10+0.5)) / 10
	return &r
}

func openAIModels(b []byte, withSize bool) []modelInfo {
	var res struct {
		Data []struct {
			ID   string `json:"id"`
			Meta struct {
				Size int64 `json:"size"`
				NCtx int64 `json:"n_ctx"`
			} `json:"meta"`
		} `json:"data"`
	}
	out := []modelInfo{}
	if json.Unmarshal(b, &res) != nil {
		return out
	}
	for _, d := range res.Data {
		if len(out) >= maxModels {
			break
		}
		mi := modelInfo{Name: clip(d.ID, 128)}
		if withSize {
			mi.SizeMB, mi.Context = mbPtr(d.Meta.Size), posPtr(d.Meta.NCtx)
		}
		out = append(out, mi)
	}
	return out
}

func gauge(v map[string]float64, name string) *float64 {
	x, ok := v[name]
	if !ok {
		return nil
	}
	return &x
}

func pct(f float64) *float64 {
	p := float64(int64(f*1000+0.5)) / 10
	return &p
}

func mbPtr(b int64) *int64 {
	if b <= 0 {
		return nil
	}
	mb := b >> 20
	return &mb
}

func posPtr(n int64) *int64 {
	if n <= 0 {
		return nil
	}
	return &n
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// localGet asks localhost only, with no credentials, a time limit and a size limit. Redirects are not followed.
func localGet(ctx context.Context, url string, limit int64) (int, []byte, error) {
	if !strings.HasPrefix(url, "http://127.0.0.1:") && !strings.HasPrefix(url, "http://[::1]:") {
		return 0, nil, errors.New("not a local address")
	}
	client := &http.Client{
		Timeout:       modelTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true,
			DialContext: (&net.Dialer{Timeout: modelTimeout}).DialContext},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return res.StatusCode, nil, err
	}
	if int64(len(b)) > limit {
		return res.StatusCode, nil, errors.New("answer too large")
	}
	return res.StatusCode, b, nil
}
