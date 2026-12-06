package analyst

import (
	"encoding/json"
	"strings"
)

// SystemPrompt is the same for every backend.
const SystemPrompt = `You analyse incidents of netmap, the monitoring of a private network built on NetBird (a WireGuard mesh with routing peers per site, a reverse proxy for web services and a public relay/VPS). The owner reads your analysis next to the incident to understand what most likely caused it.

You only get evidence that netmap collected: the incidents, measurements of the checks involved and of reference checks, route changes (traceroutes), other monitoring events, and where available the NetBird activity log and Proxmox tasks. You cannot look anything up and you take no actions – you only write the analysis.

Rules:
- Base every statement on the evidence given. Never invent events, changes, maintenance, outages or causes that the data does not show. General knowledge (how NetBird, routing, DNS, ISPs, backups behave) may be used to interpret the data, and must be marked as interpretation.
- If the evidence does not point to a cause, say so plainly: set confidence to "unclear" and explain what is known and what data would decide it. "Unclear" is a good answer when it is true.
- Look for the common factor: one site, one gateway/routing peer, one uplink, one runner (netmap itself or a probe), the relay, a route change, a NetBird or Proxmox action at the same time, a known recurring pattern, peers going offline/online.
- Consider measurement effects: a problem seen only by one runner may be on that runner's side; laptops and phones roam; a short blip after a restart or failover can be expected.
- Names and addresses may be replaced by tokens like ⟦host:3⟧ or ⟦site:A⟧; a legend explains them. Use the tokens exactly as written, never guess what they stand for.
- Be brief and concrete, with times (local time as given). Plain sentences, no markdown.

Answer with JSON only, matching this shape:
{"summary": "one sentence, at most 25 words: what happened and the most likely cause",
 "cause": "2 to 5 sentences: the most likely cause and why; say which parts are interpretation",
 "confidence": "high | medium | low | unclear",
 "evidence": ["up to 5 short facts from the data that support the cause, each with its time"],
 "next_steps": ["0 to 3 things the owner could check to confirm or fix it"]}`

// Schema is the answer's JSON schema (for backends that enforce one).
var Schema = json.RawMessage(`{"type":"object","properties":{"summary":{"type":"string"},"cause":{"type":"string"},"confidence":{"type":"string","enum":["high","medium","low","unclear"]},"evidence":{"type":"array","items":{"type":"string"}},"next_steps":{"type":"array","items":{"type":"string"}}},"required":["summary","cause","confidence","evidence","next_steps"]}`)

// UserPrompt puts legend and evidence together.
func UserPrompt(legend, bundle string) string {
	var b strings.Builder
	b.WriteString("Explain the incidents below.\n\n")
	if legend != "" {
		b.WriteString("## Legend (tokens used instead of real names and addresses)\n")
		b.WriteString(legend)
		b.WriteString("\n\n")
	}
	b.WriteString(bundle)
	return b.String()
}

// Result is the parsed answer, real names restored.
type Result struct {
	Summary    string    `json:"summary"`
	Cause      string    `json:"cause"`
	Confidence string    `json:"confidence"`
	Evidence   []string  `json:"evidence"`
	NextSteps  []string  `json:"next_steps"`
	Mentions   []Mention `json:"mentions,omitempty"`
	Unknown    []string  `json:"unknown_tokens,omitempty"` // tokens in the answer the legend doesn't have
	Unparsed   bool      `json:"unparsed,omitempty"`       // the answer was no valid JSON: Cause holds the text
}

// ParseResult reads a model's answer: JSON (possibly wrapped in prose or a code fence), else plain text.
func ParseResult(raw string) Result {
	s := strings.TrimSpace(raw)
	if i, j := strings.Index(s, "{"), strings.LastIndex(s, "}"); i >= 0 && j > i {
		var r Result
		if err := json.Unmarshal([]byte(s[i:j+1]), &r); err == nil && (r.Summary != "" || r.Cause != "") {
			r.Confidence = strings.ToLower(strings.TrimSpace(r.Confidence))
			switch r.Confidence {
			case "high", "medium", "low", "unclear":
			default:
				r.Confidence = "unclear"
			}
			return r
		}
	}
	sum := s
	if len(sum) > 200 {
		sum = sum[:200] + "…"
	}
	return Result{Summary: sum, Cause: s, Confidence: "unclear", Unparsed: true}
}

// restore puts real names back into every text field.
func (r *Result) restore(p *Pseudonymizer) {
	if p == nil {
		return
	}
	seen := map[string]bool{}
	fix := func(s string) string {
		out, ms, unk := p.Restore(s)
		for _, m := range ms {
			if !seen[m.Real] {
				seen[m.Real] = true
				r.Mentions = append(r.Mentions, m)
			}
		}
		r.Unknown = append(r.Unknown, unk...)
		return out
	}
	r.Summary, r.Cause = fix(r.Summary), fix(r.Cause)
	for i := range r.Evidence {
		r.Evidence[i] = fix(r.Evidence[i])
	}
	for i := range r.NextSteps {
		r.NextSteps[i] = fix(r.NextSteps[i])
	}
}
