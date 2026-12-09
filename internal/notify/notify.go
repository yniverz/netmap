// Package notify sends short text messages (Telegram).
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Notifier sends a text message somewhere.
type Notifier interface {
	Send(ctx context.Context, text string) error
	Name() string
}

// Telegram sends through a bot (like Uptime Kuma's Telegram notification).
type Telegram struct {
	Token  string
	ChatID string
	HTTP   *http.Client
	API    string // override (tests)
}

func (t *Telegram) Name() string { return "Telegram" }

func (t *Telegram) Send(ctx context.Context, text string) error {
	api := t.API
	if api == "" {
		api = "https://api.telegram.org"
	}
	hc := t.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	body, _ := json.Marshal(map[string]any{"chat_id": t.ChatID, "text": text, "disable_web_page_preview": true})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, api+"/bot"+url.PathEscape(t.Token)+"/sendMessage", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		// never let the token (it is in the URL) reach logs
		return fmt.Errorf("telegram: %s", strings.ReplaceAll(err.Error(), t.Token, "…"))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return fmt.Errorf("telegram: HTTP %d %s", resp.StatusCode, strings.ReplaceAll(string(b), t.Token, "…"))
	}
	return nil
}
