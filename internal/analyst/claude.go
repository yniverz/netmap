package analyst

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Claude runs one request through the official Claude Code CLI in headless mode, sandboxed: no built-in
// tools, no MCP servers, no settings, skills or slash commands, no session kept, an empty working directory.
// Auth comes from CLAUDE_CODE_OAUTH_TOKEN (`claude setup-token`) or ANTHROPIC_API_KEY in the environment.
type Claude struct {
	Bin     string // default "claude"
	Model   string // e.g. sonnet, opus, or a full model id
	Effort  string // optional: low | medium | high
	Timeout time.Duration
}

// claudeEnv: only what the CLI needs – none of the worker's other variables (its netmap token) reach it.
func claudeEnv(home string) []string {
	env := []string{"HOME=" + home, "PATH=" + os.Getenv("PATH"), "LANG=C.UTF-8",
		"DISABLE_TELEMETRY=1", "DISABLE_ERROR_REPORTING=1", "DISABLE_AUTOUPDATER=1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1",
		"CLAUDE_CODE_SKIP_PROMPT_HISTORY=1", "DISABLE_BUG_COMMAND=1"}
	for _, k := range []string{"CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY", "USER", "TMPDIR", "HTTPS_PROXY", "NO_PROXY"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func (c *Claude) Run(ctx context.Context, r Request) (Output, error) {
	bin := c.Bin
	if bin == "" {
		bin = "claude"
	}
	to := c.Timeout
	if to <= 0 {
		to = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	work, err := os.MkdirTemp("", "netmap-analyst-")
	if err != nil {
		return Output{}, err
	}
	defer os.RemoveAll(work)
	home := work
	if os.Getenv("CLAUDE_CODE_OAUTH_TOKEN") == "" && os.Getenv("ANTHROPIC_API_KEY") == "" {
		home = os.Getenv("HOME") // the CLI's own login (a developer machine)
	}
	args := []string{"-p", "--output-format", "json", "--tools", "", "--strict-mcp-config", "--mcp-config", `{"mcpServers":{}}`,
		"--setting-sources", "", "--disable-slash-commands", "--no-session-persistence", "--system-prompt", r.System}
	if c.Model != "" {
		args = append(args, "--model", c.Model)
	}
	if c.Effort != "" {
		args = append(args, "--effort", c.Effort)
	}
	if len(r.Schema) > 0 {
		args = append(args, "--json-schema", string(r.Schema))
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = work
	cmd.Env = claudeEnv(home)
	cmd.Stdin = strings.NewReader(r.Prompt)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	start := time.Now()
	err = cmd.Run()
	out := Output{Runtime: time.Since(start), Model: c.Model}
	var res struct {
		Result     string          `json:"result"`
		Structured json.RawMessage `json:"structured_output"`
		IsError    bool            `json:"is_error"`
		Usage      struct {
			Input       int `json:"input_tokens"`
			CacheCreate int `json:"cache_creation_input_tokens"`
			CacheRead   int `json:"cache_read_input_tokens"`
			Output      int `json:"output_tokens"`
		} `json:"usage"`
		ModelUsage map[string]json.RawMessage `json:"modelUsage"`
	}
	if jerr := json.Unmarshal(stdout.Bytes(), &res); jerr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if len(msg) > 300 {
			msg = msg[:300]
		}
		if err == nil {
			err = jerr
		}
		return out, fmt.Errorf("claude: %v: %s", err, msg)
	}
	if res.IsError {
		return out, fmt.Errorf("claude: %s", strings.TrimSpace(res.Result))
	}
	for m := range res.ModelUsage {
		out.Model = m
	}
	out.PromptTokens = res.Usage.Input + res.Usage.CacheCreate + res.Usage.CacheRead
	out.OutputTokens = res.Usage.Output
	out.Text = res.Result
	if len(res.Structured) > 0 && string(res.Structured) != "null" {
		out.Text = string(res.Structured)
	}
	return out, nil
}

// Worker fetches jobs for a remote backend from netmap, runs them through Claude Code and sends the answer
// back. It only ever sees pseudonymised evidence (when the backend is configured that way).
type Worker struct {
	Server string // netmap URL, e.g. http://127.0.0.1:8080
	Token  string
	Claude *Claude
	Log    *slog.Logger
	hc     *http.Client
}

func (w *Worker) do(ctx context.Context, method, path string, body any, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(w.Server, "/")+path, rd)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+w.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := w.hc.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("%s %s: HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	if out != nil && resp.StatusCode == http.StatusOK {
		return resp.StatusCode, json.Unmarshal(b, out)
	}
	return resp.StatusCode, nil
}

// Run polls every 20 s (and right after a job) until ctx ends.
func (w *Worker) Run(ctx context.Context) error {
	if w.hc == nil {
		w.hc = &http.Client{Timeout: 2 * time.Minute}
	}
	if w.Log == nil {
		w.Log = slog.Default()
	}
	if w.Server == "" || w.Token == "" || w.Claude == nil {
		return errors.New("worker needs server, token and a Claude runner")
	}
	lastErr := ""
	for {
		var job WorkerJob
		code, err := w.do(ctx, http.MethodGet, "/api/analyst/next", nil, &job)
		wait := 20 * time.Second
		switch {
		case err != nil:
			if err.Error() != lastErr {
				w.Log.Warn("netmap not reachable", "err", err)
				lastErr = err.Error()
			}
		case code == http.StatusOK && job.ID != "":
			lastErr = ""
			w.Log.Info("analysing", "job", job.ID, "prompt_chars", len(job.Request.Prompt))
			out, rerr := w.Claude.Run(ctx, job.Request)
			res := WorkerResult{ID: job.ID, Text: out.Text, Model: out.Model, RuntimeS: out.Runtime.Seconds(),
				PromptTokens: out.PromptTokens, OutputTokens: out.OutputTokens}
			if rerr != nil {
				res.Error = rerr.Error()
				w.Log.Warn("analysis failed", "job", job.ID, "err", rerr)
			}
			if _, err := w.do(ctx, http.MethodPost, "/api/analyst/result", res, nil); err != nil {
				w.Log.Warn("could not send the result", "job", job.ID, "err", err)
			}
			wait = time.Second
		default:
			lastErr = ""
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}
