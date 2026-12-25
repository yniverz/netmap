// Package llm asks a language model small, structured questions (today: where is the router with this name?).
// Backends, tried in the configured order:
//   - openai: any server with the OpenAI chat API (Open WebUI, Ollama, …), e.g. a model at home;
//   - api: the Claude API with an API key (plain HTTPS, no SDK – the repo keeps its dependencies minimal);
//   - worker: a separate `netmap worker` container fetches the questions from the core and answers them with the
//     Claude Code CLI in headless mode (a `claude setup-token` subscription token), so the core never holds it.
package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Request is one question. Schema is the JSON schema the answer must follow.
type Request struct {
	System string          `json:"system"`
	Prompt string          `json:"prompt"`
	Schema json.RawMessage `json:"schema,omitempty"`
}

// Answer is the model's JSON answer (Text) and what it cost.
type Answer struct {
	Text      string        `json:"text"`
	Model     string        `json:"model,omitempty"`
	InTokens  int           `json:"in_tokens,omitempty"`
	OutTokens int           `json:"out_tokens,omitempty"`
	Runtime   time.Duration `json:"runtime,omitempty"`
}

// Backend answers requests.
type Backend interface {
	Name() string
	// Ready: can it answer now (a worker polled recently, a key is set)? The note says why not.
	Ready() (bool, string)
	Ask(context.Context, Request) (Answer, error)
}

// Status of one backend, for the UI.
type Status struct {
	Name  string `json:"name"`
	Ready bool   `json:"ready"`
	Note  string `json:"note,omitempty"`
}

// Chain tries its backends in order; the first ready one that answers wins.
type Chain []Backend

func (c Chain) Name() string {
	n := make([]string, len(c))
	for i, b := range c {
		n[i] = b.Name()
	}
	return strings.Join(n, ",")
}

func (c Chain) Ready() (bool, string) {
	var notes []string
	for _, b := range c {
		ok, n := b.Ready()
		if ok {
			return true, ""
		}
		if n != "" {
			notes = append(notes, b.Name()+": "+n)
		}
	}
	if len(c) == 0 {
		return false, "no language model configured"
	}
	return false, strings.Join(notes, "; ")
}

func (c Chain) Statuses() []Status {
	out := make([]Status, len(c))
	for i, b := range c {
		ok, note := b.Ready()
		out[i] = Status{Name: b.Name(), Ready: ok, Note: note}
	}
	return out
}

func (c Chain) Ask(ctx context.Context, r Request) (Answer, error) {
	var errs []error
	for _, b := range c {
		if ok, note := b.Ready(); !ok {
			errs = append(errs, fmt.Errorf("%s: %s", b.Name(), note))
			continue
		}
		a, err := b.Ask(ctx, r)
		if err == nil {
			return a, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", b.Name(), err))
		if ctx.Err() != nil {
			break
		}
	}
	if len(errs) == 0 {
		return Answer{}, errors.New("no language model configured")
	}
	return Answer{}, errors.Join(errs...)
}

// API talks to the Claude API (Messages endpoint) with an API key.
type API struct {
	Key   string
	Model string // default claude-haiku-5-5
	URL   string // default https://api.anthropic.com
	HTTP  *http.Client
}

// DefaultModel: a small, fast model is plenty for reading location hints out of router names.
const DefaultModel = "claude-haiku-5-5"

func (a *API) Name() string { return "api" }

func (a *API) Ready() (bool, string) {
	if a.Key == "" {
		return false, "no API key"
	}
	return true, ""
}

func (a *API) Ask(ctx context.Context, r Request) (Answer, error) {
	model := a.Model
	if model == "" {
		model = DefaultModel
	}
	base := strings.TrimRight(a.URL, "/")
	if base == "" {
		base = "https://api.anthropic.com"
	}
	hc := a.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 2 * time.Minute}
	}
	oc := map[string]any{"effort": "low"}
	if len(r.Schema) > 0 {
		oc["format"] = map[string]any{"type": "json_schema", "schema": r.Schema}
	}
	body, err := json.Marshal(map[string]any{
		"model": model, "max_tokens": 16000, "system": r.System, "output_config": oc,
		"messages": []map[string]any{{"role": "user", "content": r.Prompt}},
	})
	if err != nil {
		return Answer{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/messages", bytes.NewReader(body))
	if err != nil {
		return Answer{}, err
	}
	req.Header.Set("x-api-key", a.Key)
	req.Header.Set("anthropic-version", "2026-10-21")
	req.Header.Set("content-type", "application/json")
	start := time.Now()
	resp, err := hc.Do(req)
	if err != nil {
		return Answer{}, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error struct {
				Type    string `json:"type"`
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		if e.Error.Message == "" {
			e.Error.Message = strings.TrimSpace(string(raw))
		}
		return Answer{}, fmt.Errorf("HTTP %d %s: %s", resp.StatusCode, e.Error.Type, clip(e.Error.Message, 300))
	}
	var m struct {
		Model      string `json:"model"`
		StopReason string `json:"stop_reason"`
		Content    []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		Usage struct {
			In          int `json:"input_tokens"`
			CacheCreate int `json:"cache_creation_input_tokens"`
			CacheRead   int `json:"cache_read_input_tokens"`
			Out         int `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return Answer{}, fmt.Errorf("answer: %w", err)
	}
	out := Answer{Model: m.Model, InTokens: m.Usage.In + m.Usage.CacheCreate + m.Usage.CacheRead, OutTokens: m.Usage.Out, Runtime: time.Since(start)}
	switch m.StopReason {
	case "refusal":
		return out, errors.New("the model declined")
	case "max_tokens":
		return out, errors.New("the answer was cut off (max_tokens)")
	}
	var sb strings.Builder
	for _, c := range m.Content {
		if c.Type == "text" {
			sb.WriteString(c.Text)
		}
	}
	out.Text = strings.TrimSpace(sb.String())
	if out.Text == "" {
		return out, errors.New("empty answer")
	}
	return out, nil
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
