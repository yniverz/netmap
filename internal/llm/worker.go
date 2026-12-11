package llm

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Queue is the core's side of the worker backend: Ask parks a request until a worker fetches it
// (GET /api/worker/next) and sends the answer (POST /api/worker/result).
type Queue struct {
	Token   string        // the worker's bearer token
	Timeout time.Duration // how long Ask waits (default 10 min)

	mu       sync.Mutex
	jobs     []*job
	lastPoll time.Time
}

type job struct {
	ID    string    `json:"id"`
	Req   Request   `json:"request"`
	taken time.Time // handed to a worker; back in the queue when it doesn't answer within 5 min
	done  chan result
}

type result struct {
	a   Answer
	err error
}

// WorkerJob is what a worker fetches; WorkerResult what it sends back.
type WorkerJob struct {
	ID      string  `json:"id"`
	Request Request `json:"request"`
}

type WorkerResult struct {
	ID        string  `json:"id"`
	Text      string  `json:"text"`
	Model     string  `json:"model,omitempty"`
	Error     string  `json:"error,omitempty"`
	InTokens  int     `json:"in_tokens,omitempty"`
	OutTokens int     `json:"out_tokens,omitempty"`
	RuntimeS  float64 `json:"runtime_s,omitempty"`
}

func (q *Queue) Name() string { return "worker" }

func (q *Queue) Ready() (bool, string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.lastPoll.IsZero() {
		return false, "no worker has asked for work yet"
	}
	if d := time.Since(q.lastPoll); d > 2*time.Minute {
		return false, fmt.Sprintf("worker last seen %s ago", d.Round(time.Second))
	}
	return true, ""
}

func (q *Queue) Ask(ctx context.Context, r Request) (Answer, error) {
	id := make([]byte, 8)
	_, _ = rand.Read(id)
	j := &job{ID: hex.EncodeToString(id), Req: r, done: make(chan result, 1)}
	q.mu.Lock()
	q.jobs = append(q.jobs, j)
	q.mu.Unlock()
	to := q.Timeout
	if to <= 0 {
		to = 10 * time.Minute
	}
	t := time.NewTimer(to)
	defer t.Stop()
	defer q.drop(j.ID)
	select {
	case res := <-j.done:
		return res.a, res.err
	case <-ctx.Done():
		return Answer{}, ctx.Err()
	case <-t.C:
		return Answer{}, errors.New("no worker answered in time")
	}
}

func (q *Queue) drop(id string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for i, j := range q.jobs {
		if j.ID == id {
			q.jobs = append(q.jobs[:i], q.jobs[i+1:]...)
			return
		}
	}
}

// next hands out the oldest job no worker is busy with.
func (q *Queue) next() *WorkerJob {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.lastPoll = time.Now()
	for _, j := range q.jobs {
		if j.taken.IsZero() || time.Since(j.taken) > 5*time.Minute {
			j.taken = time.Now()
			return &WorkerJob{ID: j.ID, Request: j.Req}
		}
	}
	return nil
}

func (q *Queue) finish(r WorkerResult) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, j := range q.jobs {
		if j.ID != r.ID {
			continue
		}
		res := result{a: Answer{Text: r.Text, Model: r.Model, InTokens: r.InTokens, OutTokens: r.OutTokens, Runtime: time.Duration(r.RuntimeS * float64(time.Second))}}
		if r.Error != "" {
			res.err = errors.New(r.Error)
		}
		select {
		case j.done <- res:
		default:
		}
		return true
	}
	return false
}

func (q *Queue) authorized(r *http.Request) bool {
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	return q.Token != "" && subtle.ConstantTimeCompare([]byte(got), []byte(q.Token)) == 1
}

// Routes registers the worker protocol (bearer token, nothing else is served to it).
func (q *Queue) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/worker/next", func(w http.ResponseWriter, r *http.Request) {
		if !q.authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		j := q.next()
		if j == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(j)
	})
	mux.HandleFunc("POST /api/worker/result", func(w http.ResponseWriter, r *http.Request) {
		if !q.authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var res WorkerResult
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&res); err != nil || res.ID == "" {
			http.Error(w, "bad result", http.StatusBadRequest)
			return
		}
		if !q.finish(res) {
			http.Error(w, "unknown job (timed out?)", http.StatusGone)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

// Claude runs one request through the Claude Code CLI in headless mode, sandboxed: no tools, no MCP servers,
// no settings, skills or slash commands, no session kept, an empty working directory. Auth comes from
// CLAUDE_CODE_OAUTH_TOKEN (`claude setup-token`) or ANTHROPIC_API_KEY in the environment.
type Claude struct {
	Bin     string // default "claude"
	Model   string // default "haiku"
	Timeout time.Duration
}

// claudeEnv: only what the CLI needs – the worker's netmap token never reaches it.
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

func (c *Claude) Run(ctx context.Context, r Request) (Answer, error) {
	bin, model := c.Bin, c.Model
	if bin == "" {
		bin = "claude"
	}
	if model == "" {
		model = "haiku"
	}
	to := c.Timeout
	if to <= 0 {
		to = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	work, err := os.MkdirTemp("", "netmap-worker-")
	if err != nil {
		return Answer{}, err
	}
	defer os.RemoveAll(work)
	home := work
	if os.Getenv("CLAUDE_CODE_OAUTH_TOKEN") == "" && os.Getenv("ANTHROPIC_API_KEY") == "" {
		home = os.Getenv("HOME") // the CLI's own login (a developer machine)
	}
	args := []string{"-p", "--output-format", "json", "--tools", "", "--strict-mcp-config", "--mcp-config", `{"mcpServers":{}}`,
		"--setting-sources", "", "--disable-slash-commands", "--no-session-persistence", "--system-prompt", r.System,
		"--model", model, "--effort", "low"}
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
	out := Answer{Runtime: time.Since(start), Model: model}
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
		if err == nil {
			err = jerr
		}
		return out, fmt.Errorf("claude: %v: %s", err, clip(msg, 300))
	}
	if res.IsError {
		return out, fmt.Errorf("claude: %s", clip(strings.TrimSpace(res.Result), 300))
	}
	for m := range res.ModelUsage {
		out.Model = m
	}
	out.InTokens = res.Usage.Input + res.Usage.CacheCreate + res.Usage.CacheRead
	out.OutTokens = res.Usage.Output
	out.Text = res.Result
	if len(res.Structured) > 0 && string(res.Structured) != "null" {
		out.Text = string(res.Structured)
	}
	return out, nil
}

// Worker fetches requests from the core, answers them with Claude Code and sends the answers back.
type Worker struct {
	Server string // the core's URL, e.g. http://192.0.2.10:8080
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
		return resp.StatusCode, fmt.Errorf("%s %s: HTTP %d: %s", method, path, resp.StatusCode, clip(strings.TrimSpace(string(b)), 200))
	}
	if out != nil && resp.StatusCode == http.StatusOK {
		return resp.StatusCode, json.Unmarshal(b, out)
	}
	return resp.StatusCode, nil
}

// Run polls every 30 s (right away after a job) until ctx ends.
func (w *Worker) Run(ctx context.Context) error {
	if w.hc == nil {
		w.hc = &http.Client{Timeout: time.Minute}
	}
	if w.Log == nil {
		w.Log = slog.Default()
	}
	if w.Server == "" || w.Token == "" || w.Claude == nil {
		return errors.New("worker needs NETMAP_SERVER, NETMAP_WORKER_TOKEN and the Claude CLI")
	}
	lastErr := ""
	for {
		var job WorkerJob
		code, err := w.do(ctx, http.MethodGet, "/api/worker/next", nil, &job)
		wait := 30 * time.Second
		switch {
		case err != nil:
			if err.Error() != lastErr {
				w.Log.Warn("core not reachable", "err", err)
				lastErr = err.Error()
			}
		case code == http.StatusOK && job.ID != "":
			lastErr = ""
			w.Log.Info("answering", "job", job.ID, "prompt_chars", len(job.Request.Prompt))
			a, rerr := w.Claude.Run(ctx, job.Request)
			res := WorkerResult{ID: job.ID, Text: a.Text, Model: a.Model, InTokens: a.InTokens, OutTokens: a.OutTokens, RuntimeS: a.Runtime.Seconds()}
			if rerr != nil {
				res.Error = rerr.Error()
				w.Log.Warn("failed", "job", job.ID, "err", rerr)
			}
			if _, err := w.do(ctx, http.MethodPost, "/api/worker/result", res, nil); err != nil {
				w.Log.Warn("could not send the answer", "job", job.ID, "err", err)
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
