package analyst

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Request is one analysis to run.
type Request struct {
	System string          `json:"system"`
	Prompt string          `json:"prompt"`
	Schema json.RawMessage `json:"schema,omitempty"`
}

// Output is a backend's raw answer.
type Output struct {
	Text         string        `json:"text"`
	Model        string        `json:"model,omitempty"`
	Runtime      time.Duration `json:"runtime"`
	PromptTokens int           `json:"prompt_tokens,omitempty"`
	OutputTokens int           `json:"output_tokens,omitempty"`
	Warn         string        `json:"warn,omitempty"`
}

// Backend answers analysis requests.
type Backend interface {
	Name() string
	// Pseudonymize: names and addresses are replaced before the evidence leaves netmap.
	Pseudonymize() bool
	// Available says whether the backend can take a job now (and why not).
	Available(ctx context.Context) (bool, string)
	// Run answers one request. Remote backends (a worker fetches the job) don't implement it.
	Run(ctx context.Context, r Request) (Output, error)
	// Remote: a worker process fetches the job through the API.
	Remote() bool
	// MaxPromptChars: the longest prompt it takes without cutting (0 = no limit known).
	MaxPromptChars() int
}

// ---------------------------------------------------------------- local: Ollama or OpenAI-compatible

// Local talks to a self-hosted model: Ollama's native API (num_ctx can be set) or any OpenAI-compatible
// /v1/chat/completions endpoint (context size is then the server's).
type Local struct {
	ID      string // backend name, e.g. "local"
	BaseURL string
	API     string // ollama | openai
	Model   string
	NumCtx  int  // Ollama: context window to request
	Think   bool // Ollama: let thinking models reason first
	Key     string
	Pseudo  bool
	Timeout time.Duration
	hc      *http.Client
}

func (l *Local) Name() string       { return l.ID }
func (l *Local) Pseudonymize() bool { return l.Pseudo }
func (l *Local) Remote() bool       { return false }
func (l *Local) client() *http.Client {
	if l.hc == nil {
		l.hc = &http.Client{}
	}
	return l.hc
}

// MaxPromptChars leaves room for the answer and the model's reasoning. Evidence is mostly numbers, times and
// names: it tokenises at only ~1.7 characters per token (measured with Qwen), so 1.5 is assumed.
func (l *Local) MaxPromptChars() int {
	if l.API != "ollama" || l.NumCtx <= 0 {
		return 0
	}
	reserve := 3000
	if l.Think {
		reserve = 9000
	}
	if l.NumCtx <= reserve*2 {
		return l.NumCtx
	}
	return (l.NumCtx - reserve) * 3 / 2
}

func (l *Local) Available(ctx context.Context) (bool, string) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	path := "/api/tags"
	if l.API == "openai" {
		path = "/v1/models"
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(l.BaseURL, "/")+path, nil)
	if l.Key != "" {
		req.Header.Set("Authorization", "Bearer "+l.Key)
	}
	resp, err := l.client().Do(req)
	if err != nil {
		return false, "unreachable"
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	if !strings.Contains(string(body), `"`+l.Model+`"`) && !strings.Contains(string(body), `"`+l.Model+`:latest"`) {
		return false, "model " + l.Model + " not installed"
	}
	return true, ""
}

func (l *Local) Run(ctx context.Context, r Request) (Output, error) {
	if l.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, l.Timeout)
		defer cancel()
	}
	start := time.Now()
	msgs := []map[string]string{{"role": "system", "content": r.System}, {"role": "user", "content": r.Prompt}}
	var body any
	path := "/api/chat"
	if l.API == "openai" {
		path = "/v1/chat/completions"
		body = map[string]any{"model": l.Model, "messages": msgs, "temperature": 0.2,
			"response_format": map[string]any{"type": "json_object"}}
	} else {
		opts := map[string]any{"temperature": 0.2}
		if l.NumCtx > 0 {
			opts["num_ctx"] = l.NumCtx
		}
		b := map[string]any{"model": l.Model, "messages": msgs, "stream": false, "options": opts, "keep_alive": "10m",
			"think": l.Think}
		if len(r.Schema) > 0 {
			b["format"] = r.Schema
		}
		body = b
	}
	buf, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(l.BaseURL, "/")+path, bytes.NewReader(buf))
	if err != nil {
		return Output{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if l.Key != "" {
		req.Header.Set("Authorization", "Bearer "+l.Key)
	}
	resp, err := l.client().Do(req)
	if err != nil {
		return Output{}, err
	}
	defer resp.Body.Close()
	rb, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return Output{}, err
	}
	if resp.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(rb))
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return Output{}, fmt.Errorf("HTTP %d: %s", resp.StatusCode, msg)
	}
	out := Output{Model: l.Model, Runtime: time.Since(start)}
	if l.API == "openai" {
		var or struct {
			Choices []struct {
				Message struct {
					Content string `json:"content"`
				} `json:"message"`
				FinishReason string `json:"finish_reason"`
			} `json:"choices"`
			Usage struct {
				Prompt     int `json:"prompt_tokens"`
				Completion int `json:"completion_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(rb, &or); err != nil || len(or.Choices) == 0 {
			return out, errors.New("unexpected answer from the OpenAI-compatible endpoint")
		}
		out.Text = or.Choices[0].Message.Content
		out.PromptTokens, out.OutputTokens = or.Usage.Prompt, or.Usage.Completion
		if or.Choices[0].FinishReason == "length" {
			out.Warn = "answer cut off at the length limit"
		}
		return out, nil
	}
	var oc struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		DoneReason  string `json:"done_reason"`
		PromptEval  int    `json:"prompt_eval_count"`
		EvalCount   int    `json:"eval_count"`
		ErrorString string `json:"error"`
	}
	if err := json.Unmarshal(rb, &oc); err != nil {
		return out, fmt.Errorf("unexpected answer from Ollama: %w", err)
	}
	if oc.ErrorString != "" {
		return out, errors.New(oc.ErrorString)
	}
	out.Text, out.PromptTokens, out.OutputTokens = oc.Message.Content, oc.PromptEval, oc.EvalCount
	if l.NumCtx > 0 && oc.PromptEval >= l.NumCtx-8 {
		out.Warn = fmt.Sprintf("prompt filled the whole context (%d tokens): Ollama may have cut it", oc.PromptEval)
	}
	if oc.DoneReason == "length" {
		out.Warn = strings.TrimPrefix(out.Warn+"; answer cut off at the context limit", "; ")
	}
	return out, nil
}

// ---------------------------------------------------------------- remote: Claude Code worker

// Remote is a backend served by `netmap analyst` (Claude Code headless) polling the API.
type Remote struct {
	ID       string
	Pseudo   bool
	lastSeen func() time.Time
	maxChars int
}

func (r *Remote) Name() string       { return r.ID }
func (r *Remote) Pseudonymize() bool { return r.Pseudo }
func (r *Remote) Remote() bool       { return true }
func (r *Remote) MaxPromptChars() int {
	if r.maxChars > 0 {
		return r.maxChars
	}
	return 400_000
}
func (r *Remote) Run(context.Context, Request) (Output, error) {
	return Output{}, errors.New("remote backend: the worker fetches its jobs")
}
func (r *Remote) Available(context.Context) (bool, string) {
	if r.lastSeen == nil {
		return false, "no worker"
	}
	t := r.lastSeen()
	if t.IsZero() {
		return false, "no worker has connected"
	}
	if time.Since(t) > 90*time.Second {
		return false, "worker silent since " + t.UTC().Format("15:04 UTC")
	}
	return true, ""
}

// ParseLocal reads NETMAP_ANALYST_LOCAL: "url=http://host:11434 model=qwen3:32b api=ollama num_ctx=32768 think=on pseudonymize=off".
func ParseLocal(name, cfg string) (*Local, error) {
	l := &Local{ID: name, API: "ollama", NumCtx: 32768, Think: true, Timeout: 20 * time.Minute}
	for _, f := range strings.Fields(cfg) {
		k, v, ok := strings.Cut(f, "=")
		if !ok {
			return nil, fmt.Errorf("%q is not key=value", f)
		}
		switch k {
		case "url":
			u, err := url.Parse(v)
			if err != nil || u.Host == "" {
				return nil, fmt.Errorf("bad url %q", v)
			}
			l.BaseURL = strings.TrimRight(v, "/")
		case "model":
			l.Model = v
		case "api":
			if v != "ollama" && v != "openai" {
				return nil, fmt.Errorf("api must be ollama or openai")
			}
			l.API = v
		case "num_ctx":
			if _, err := fmt.Sscanf(v, "%d", &l.NumCtx); err != nil || l.NumCtx < 2048 {
				return nil, fmt.Errorf("num_ctx must be a number ≥ 2048")
			}
		case "think":
			l.Think = v == "on" || v == "true" || v == "1"
		case "pseudonymize":
			l.Pseudo = v == "on" || v == "true" || v == "1"
		case "timeout":
			d, err := time.ParseDuration(v)
			if err != nil {
				return nil, fmt.Errorf("bad timeout %q", v)
			}
			l.Timeout = d
		default:
			return nil, fmt.Errorf("unknown key %q", k)
		}
	}
	if l.BaseURL == "" || l.Model == "" {
		return nil, errors.New("url= and model= are required")
	}
	return l, nil
}
