package llm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOpenAI(t *testing.T) {
	status, answer := 200, `{"choices":[{"finish_reason":"stop","message":{"content":"{\"routers\":[]}"}}],"usage":{"prompt_tokens":7,"completion_tokens":3}}`
	var got map[string]any
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/chat/completions" || r.Header.Get("Authorization") != "Bearer k" {
			t.Errorf("path %s, auth %q", r.URL.Path, r.Header.Get("Authorization"))
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, answer)
	}))
	defer ts.Close()
	o := &OpenAI{URL: ts.URL + "/api", Key: "k", Model: "m1"}
	req := Request{System: "s", Prompt: "p", Schema: json.RawMessage(`{"type":"object"}`)}
	a, err := o.Ask(context.Background(), req)
	if err != nil || a.Text != `{"routers":[]}` || a.Model != "m1" || a.InTokens != 7 || a.OutTokens != 3 {
		t.Fatalf("%+v %v", a, err)
	}
	b, _ := json.Marshal(got)
	for _, want := range []string{`"model":"m1"`, `"json_schema"`, `"role":"system"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("request lacks %s: %s", want, b)
		}
	}
	for _, c := range []struct {
		status int
		answer string
	}{{400, `{"detail":"Model not found"}`}, {200, `{"choices":[]}`}, {200, `{"choices":[{"finish_reason":"length","message":{"content":"{"}}]}`}} {
		status, answer = c.status, c.answer
		if _, err := o.Ask(context.Background(), req); err == nil {
			t.Errorf("%d %s: no error", c.status, c.answer)
		}
	}
	if ok, _ := (&OpenAI{URL: "x"}).Ready(); ok {
		t.Error("ready without a model")
	}
}
