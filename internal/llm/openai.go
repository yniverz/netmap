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

// OpenAI talks to any server with the OpenAI chat API (Open WebUI, Ollama, llama.cpp, vLLM, …), e.g. a model at home.
type OpenAI struct {
	URL   string // base URL; "/chat/completions" is added, e.g. https://ai.example.com/api or http://192.0.2.10:11434/v1
	Key   string // bearer token (empty = none)
	Model string
	HTTP  *http.Client
}

func (o *OpenAI) Name() string { return "openai" }

func (o *OpenAI) Ready() (bool, string) {
	if o.URL == "" || o.Model == "" {
		return false, "no URL or model"
	}
	return true, ""
}

func (o *OpenAI) Ask(ctx context.Context, r Request) (Answer, error) {
	body := map[string]any{"model": o.Model, "stream": false, "temperature": 0, "messages": []map[string]any{
		{"role": "system", "content": r.System}, {"role": "user", "content": r.Prompt}}}
	if len(r.Schema) > 0 {
		body["response_format"] = map[string]any{"type": "json_schema",
			"json_schema": map[string]any{"name": "answer", "strict": true, "schema": r.Schema}}
	}
	b, err := json.Marshal(body)
	if err != nil {
		return Answer{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(o.URL, "/")+"/chat/completions", bytes.NewReader(b))
	if err != nil {
		return Answer{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if o.Key != "" {
		req.Header.Set("Authorization", "Bearer "+o.Key)
	}
	hc := o.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 5 * time.Minute}
	}
	start := time.Now()
	resp, err := hc.Do(req)
	if err != nil {
		return Answer{}, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return Answer{}, fmt.Errorf("HTTP %d: %s", resp.StatusCode, clip(strings.TrimSpace(string(raw)), 300))
	}
	var m struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
		Usage struct {
			In  int `json:"prompt_tokens"`
			Out int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return Answer{}, fmt.Errorf("answer: %w", err)
	}
	out := Answer{Model: o.Model, InTokens: m.Usage.In, OutTokens: m.Usage.Out, Runtime: time.Since(start)}
	if len(m.Choices) == 0 {
		return out, errors.New("empty answer")
	}
	if m.Choices[0].FinishReason == "length" {
		return out, errors.New("the answer was cut off")
	}
	if out.Text = strings.TrimSpace(m.Choices[0].Message.Content); out.Text == "" {
		return out, errors.New("empty answer")
	}
	return out, nil
}
