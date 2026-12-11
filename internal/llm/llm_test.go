package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAPI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" || r.Header.Get("x-api-key") != "k" || r.Header.Get("anthropic-version") == "" {
			http.Error(w, `{"error":{"type":"authentication_error","message":"bad"}}`, 401)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		oc, _ := body["output_config"].(map[string]any)
		if body["model"] != DefaultModel || oc["format"] == nil || body["system"] != "sys" {
			http.Error(w, `{"error":{"type":"invalid_request_error","message":"body"}}`, 400)
			return
		}
		_, _ = w.Write([]byte(`{"model":"` + DefaultModel + `","stop_reason":"end_turn","content":[{"type":"thinking","thinking":""},{"type":"text","text":"{\"ok\":true}"}],"usage":{"input_tokens":10,"output_tokens":3}}`))
	}))
	defer srv.Close()
	a := &API{Key: "k", URL: srv.URL}
	ans, err := a.Ask(context.Background(), Request{System: "sys", Prompt: "p", Schema: json.RawMessage(`{"type":"object"}`)})
	if err != nil || ans.Text != `{"ok":true}` || ans.InTokens != 10 {
		t.Fatalf("answer %+v err %v", ans, err)
	}
	if _, err := (&API{Key: "wrong", URL: srv.URL}).Ask(context.Background(), Request{}); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("want a 401 error, got %v", err)
	}
}

func TestQueueAndChain(t *testing.T) {
	q := &Queue{Token: "secret-token", Timeout: 5 * time.Second}
	mux := http.NewServeMux()
	q.Routes(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	if ok, _ := q.Ready(); ok {
		t.Fatal("no worker yet: not ready")
	}
	// a fake worker: answers every job with {"n":1}
	go func() {
		for i := 0; i < 50; i++ {
			req, _ := http.NewRequest("GET", srv.URL+"/api/worker/next", nil)
			req.Header.Set("Authorization", "Bearer secret-token")
			resp, err := http.DefaultClient.Do(req)
			if err == nil && resp.StatusCode == 200 {
				var j WorkerJob
				_ = json.NewDecoder(resp.Body).Decode(&j)
				resp.Body.Close()
				b, _ := json.Marshal(WorkerResult{ID: j.ID, Text: `{"n":1}`, Model: "haiku"})
				r2, _ := http.NewRequest("POST", srv.URL+"/api/worker/result", strings.NewReader(string(b)))
				r2.Header.Set("Authorization", "Bearer secret-token")
				if resp2, err := http.DefaultClient.Do(r2); err == nil {
					resp2.Body.Close()
				}
				return
			} else if err == nil {
				resp.Body.Close()
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	// the worker polls first, so the queue is ready
	for i := 0; i < 50; i++ {
		if ok, _ := q.Ready(); ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	ch := Chain{&API{}, q} // the API has no key: skipped
	ans, err := ch.Ask(context.Background(), Request{Prompt: "x"})
	if err != nil || ans.Text != `{"n":1}` {
		t.Fatalf("chain answer %+v err %v", ans, err)
	}
	// wrong token
	req, _ := http.NewRequest("GET", srv.URL+"/api/worker/next", nil)
	req.Header.Set("Authorization", "Bearer nope")
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != 401 {
		t.Fatalf("wrong token: %d", resp.StatusCode)
	}
	resp.Body.Close()
}
