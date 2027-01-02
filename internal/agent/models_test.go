// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

type fakeLocal struct {
	listen  map[int]bool
	answers map[string]struct {
		code int
		body string
	}
	asked []string
}

func (f *fakeLocal) set(url string, code int, body string) {
	f.answers[url] = struct {
		code int
		body string
	}{code, body}
}

func newFakeModels() (*modelReader, *fakeLocal, *time.Time) {
	now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	f := &fakeLocal{listen: map[int]bool{}, answers: map[string]struct {
		code int
		body string
	}{}}
	m := newModelReader()
	m.now = func() time.Time { return now }
	m.open = func(p string) (io.ReadCloser, error) {
		if p != "/proc/net/tcp" {
			return nil, errors.New("missing")
		}
		var b strings.Builder
		b.WriteString("  sl  local_address rem_address   st\n")
		for port := range f.listen {
			fmt.Fprintf(&b, "   0: 0100007F:%04X 00000000:0000 0A 00000000:00000000\n", port)
		}
		return io.NopCloser(strings.NewReader(b.String())), nil
	}
	m.get = func(_ context.Context, url string, _ int64) (int, []byte, error) {
		f.asked = append(f.asked, url)
		var port int
		_, _ = fmt.Sscanf(url[strings.LastIndex(url, ":")+1:], "%d", &port)
		if !f.listen[port] {
			return 0, nil, errors.New("connection refused")
		}
		a, ok := f.answers[url]
		if !ok {
			return 0, nil, errors.New("connection refused")
		}
		return a.code, []byte(a.body), nil
	}
	return m, f, &now
}

const vllmMetrics1 = `# HELP vllm:num_requests_running Number of requests in model execution batches.
# TYPE vllm:num_requests_running gauge
vllm:num_requests_running{engine="0",model_name="secret-model"} 3.0
vllm:num_requests_waiting{engine="0",model_name="secret-model"} 7.0
vllm:kv_cache_usage_perc{engine="0",model_name="secret-model"} 0.425
vllm:generation_tokens_total{engine="0",model_name="secret-model"} 1000.0
vllm:prompt_tokens_total{engine="0",model_name="secret-model"} 500.0
vllm:request_success_total{engine="0",finished_reason="stop",model_name="secret-model"} 40.0
vllm:request_success_total{engine="0",finished_reason="error",model_name="secret-model"} 1.0
vllm:request_success_total{engine="0",finished_reason="abort",model_name="secret-model"} 1.0
`

func TestModelsNothingListening(t *testing.T) {
	m, f, _ := newFakeModels()
	if got := m.read(); got != nil {
		t.Fatalf("got %+v", got)
	}
	if len(f.asked) != 0 {
		t.Fatalf("asked %v with nothing listening", f.asked)
	}
}

func TestModelsOllama(t *testing.T) {
	m, f, _ := newFakeModels()
	f.listen[11434] = true
	f.set("http://127.0.0.1:11434/", 200, "Ollama is running")
	f.set("http://127.0.0.1:11434/api/ps", 200, `{"models":[{"name":"llama3.2:3b","model":"llama3.2:3b","size":3355443200,"size_vram":3221225472,"context_length":8192,"expires_at":"2026-11-14T12:05:00Z"}]}`)
	f.set("http://127.0.0.1:11434/api/version", 200, `{"version":"0.12.3"}`)
	got := m.read()
	if len(got) != 1 || got[0].Kind != "ollama" || !got[0].Up || got[0].Version != "0.12.3" || len(got[0].Models) != 1 {
		t.Fatalf("got %+v", got)
	}
	mi := got[0].Models[0]
	if mi.Name != "llama3.2:3b" || *mi.SizeMB != 3200 || *mi.VRAMMB != 3072 || *mi.Context != 8192 || got[0].TokensPS != nil {
		t.Fatalf("model %+v", mi)
	}
}

func TestModelsAnotherAppOnACommonPortIsLeftAlone(t *testing.T) {
	m, f, now := newFakeModels()
	f.listen[8000], f.listen[8080] = true, true
	f.set("http://127.0.0.1:8000/metrics", 200, "# a customer's own app metrics\nhttp_requests_total 5\n")
	f.set("http://127.0.0.1:8080/v1/models", 404, "<html>not found</html>")
	if got := m.read(); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
	first := len(f.asked)
	for i := 0; i < 30; i++ { // half an hour: not asked again
		*now = now.Add(time.Minute)
		m.read()
	}
	if len(f.asked) != first {
		t.Fatalf("asked again within the hour: %v", f.asked[first:])
	}
	*now = now.Add(31 * time.Minute)
	m.read()
	if len(f.asked) == first {
		t.Fatal("never looked again after an hour")
	}
}

func TestModelsVLLMRates(t *testing.T) {
	m, f, now := newFakeModels()
	f.listen[8000] = true
	f.set("http://127.0.0.1:8000/metrics", 200, vllmMetrics1)
	f.set("http://127.0.0.1:8000/v1/models", 200, `{"object":"list","data":[{"id":"Qwen/Qwen3-8B","object":"model","owned_by":"vllm","max_model_len":32768}]}`)
	f.set("http://127.0.0.1:8000/version", 200, `{"version":"0.11.2"}`)
	got := m.read()
	s := got[0]
	if s.Kind != "vllm" || !s.Up || !s.Metrics || *s.Running != 3 || *s.Waiting != 7 || *s.KVCachePc != 42.5 || s.TokensPS != nil || s.Errors != nil {
		t.Fatalf("first sample %+v", s)
	}
	if len(s.Models) != 1 || s.Models[0].Name != "Qwen/Qwen3-8B" || s.Version != "0.11.2" {
		t.Fatalf("models %+v version %q", s.Models, s.Version)
	}
	*now = now.Add(time.Minute)
	m2 := strings.NewReplacer("generation_tokens_total{engine=\"0\",model_name=\"secret-model\"} 1000.0", "generation_tokens_total{engine=\"0\",model_name=\"secret-model\"} 7000.0",
		"finished_reason=\"stop\",model_name=\"secret-model\"} 40.0", "finished_reason=\"stop\",model_name=\"secret-model\"} 58.0",
		"finished_reason=\"error\",model_name=\"secret-model\"} 1.0", "finished_reason=\"error\",model_name=\"secret-model\"} 2.0",
		"finished_reason=\"abort\",model_name=\"secret-model\"} 1.0", "finished_reason=\"abort\",model_name=\"secret-model\"} 2.0").Replace(vllmMetrics1)
	f.set("http://127.0.0.1:8000/metrics", 200, m2)
	s = m.read()[0]
	if s.TokensPS == nil || *s.TokensPS != 100 || *s.Finished != 20 || *s.Errors != 2 {
		t.Fatalf("rates tokens=%v finished=%v errors=%v", s.TokensPS, s.Finished, s.Errors)
	}
	// A restarted server (counters back at zero) gives no rate rather than a negative one.
	*now = now.Add(time.Minute)
	f.set("http://127.0.0.1:8000/metrics", 200, strings.ReplaceAll(vllmMetrics1, "1000.0", "5.0"))
	if s = m.read()[0]; s.TokensPS != nil {
		t.Fatalf("rate after a restart: %v", *s.TokensPS)
	}
	// The old KV cache name still works.
	f.set("http://127.0.0.1:8000/metrics", 200, strings.ReplaceAll(vllmMetrics1, "kv_cache_usage_perc", "gpu_cache_usage_perc"))
	if s = m.read()[0]; s.KVCachePc == nil || *s.KVCachePc != 42.5 {
		t.Fatal("old KV cache metric not read")
	}
}

func TestModelsLlamaCppWithoutMetricsAndGoingAway(t *testing.T) {
	m, f, now := newFakeModels()
	f.listen[9931] = true
	models := `{"models":[],"object":"list","data":[{"id":"gemma-3-4b","object":"model","owned_by":"llamacpp","meta":{"size":2489757856,"n_ctx":4096}}]}`
	f.set("http://127.0.0.1:9931/v1/models", 200, models)
	f.set("http://127.0.0.1:9931/health", 200, `{"status":"ok"}`)
	f.set("http://127.0.0.1:9931/metrics", 501, `{"error":{"message":"This server does not support metrics endpoint. Start it with --metrics"}}`)
	s := m.read()[0]
	if s.Kind != "llamacpp" || !s.Up || s.Metrics || s.Models[0].Name != "gemma-3-4b" || *s.Models[0].SizeMB != 2374 || s.Running != nil {
		t.Fatalf("got %+v", s)
	}
	// The server stops: reported down, not silently gone, then forgotten after a day.
	delete(f.listen, 9931)
	*now = now.Add(time.Minute)
	if got := m.read(); len(got) != 1 || got[0].Up {
		t.Fatalf("after it stopped: %+v", got)
	}
	*now = now.Add(25 * time.Hour)
	if got := m.read(); len(got) != 0 {
		t.Fatalf("still reported a day later: %+v", got)
	}
}

func TestModelsNeverAsksPrivateEndpointsOrKeepsLabels(t *testing.T) {
	m, f, now := newFakeModels()
	f.listen[11434], f.listen[8000], f.listen[9931] = true, true, true
	f.set("http://127.0.0.1:11434/", 200, "Ollama is running")
	f.set("http://127.0.0.1:11434/api/ps", 200, `{"models":[]}`)
	f.set("http://127.0.0.1:8000/metrics", 200, vllmMetrics1)
	f.set("http://127.0.0.1:9931/v1/models", 200, `{"data":[{"id":"m","owned_by":"llamacpp"}]}`)
	f.set("http://127.0.0.1:9931/health", 200, `{"status":"ok"}`)
	for i := 0; i < 3; i++ {
		got := m.read()
		if strings.Contains(fmt.Sprintf("%+v", got), "secret-model") {
			t.Fatalf("a metric label value was kept: %+v", got)
		}
		*now = now.Add(time.Minute)
	}
	for _, u := range f.asked {
		for _, bad := range []string{"/slots", "/props", "/v1/responses", "/api/usage", "/api/balance", "/tools", "/v1/stream"} {
			if strings.Contains(u, bad) {
				t.Fatalf("asked %s", u)
			}
		}
	}
}

func TestLocalGetRefusesOtherHosts(t *testing.T) {
	for _, u := range []string{"http://example.com/metrics", "http://10.0.0.1:8000/metrics", "https://127.0.0.1:8000/", "http://127.0.0.1.evil.com:80/"} {
		if _, _, err := localGet(context.Background(), u, 10); err == nil {
			t.Fatalf("%s was allowed", u)
		}
	}
}

func TestModelsLookForNewServersOnlyEveryTenMinutes(t *testing.T) {
	m, f, now := newFakeModels()
	opens := 0
	open := m.open
	m.open = func(p string) (io.ReadCloser, error) { opens++; return open(p) }
	for i := 0; i < 10; i++ { // minutes 0..9: one look (tcp and tcp6)
		m.read()
		*now = now.Add(time.Minute)
	}
	if opens != 2 {
		t.Fatalf("/proc read %d times in 10 minutes", opens)
	}
	// A server that starts is found at the next look, then asked every minute without reading /proc.
	f.listen[11434] = true
	f.set("http://127.0.0.1:11434/", 200, "Ollama is running")
	f.set("http://127.0.0.1:11434/api/ps", 200, `{"models":[]}`)
	if got := m.read(); len(got) != 1 {
		t.Fatalf("not found at minute 10: %+v", got)
	}
	opens = 0
	for i := 0; i < 5; i++ {
		*now = now.Add(time.Minute)
		if got := m.read(); len(got) != 1 || !got[0].Up {
			t.Fatalf("minute %d: %+v", i, got)
		}
	}
	if opens != 0 {
		t.Fatalf("/proc read %d times while only known servers were asked", opens)
	}
}
