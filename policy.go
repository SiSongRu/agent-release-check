// Package agentpolicy evaluates structured agent tool requests against an explicit allowlist.
package agentpolicy

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

type Policy struct {
	Rules []Rule `json:"rules"`
}

type Rule struct {
	Agent       string   `json:"agent"`
	Tool        string   `json:"tool"`
	Destination string   `json:"destination"`
	Fields      []string `json:"fields"`
	Effect      string   `json:"effect"`
}

type Request struct {
	ID          string   `json:"id"`
	Agent       string   `json:"agent"`
	Tool        string   `json:"tool"`
	Destination string   `json:"destination"`
	Fields      []string `json:"fields"`
}

type Decision struct {
	Outcome string `json:"outcome"`
	Reason  string `json:"reason"`
}

type Delta struct {
	ID        string   `json:"id"`
	Baseline  Decision `json:"baseline"`
	Candidate Decision `json:"candidate"`
	Expanded  bool     `json:"access_expanded"`
}

func Decode[T any](r io.Reader) (T, error) {
	var value T
	decoder := json.NewDecoder(r)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		return value, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return value, errors.New("expected exactly one JSON value")
	}
	return value, nil
}

func validIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || strings.ContainsRune("._-", c)) {
			return false
		}
	}
	return true
}

func validFields(fields []string) bool {
	if fields == nil {
		return false
	}
	seen := make(map[string]bool, len(fields))
	for _, field := range fields {
		if !validIdentifier(field) || seen[field] {
			return false
		}
		seen[field] = true
	}
	return true
}

func (p Policy) Validate() error {
	if p.Rules == nil {
		return errors.New("policy requires a rules array")
	}
	seen := make(map[[3]string]bool)
	for i, rule := range p.Rules {
		key := [3]string{rule.Agent, rule.Tool, rule.Destination}
		if !validIdentifier(key[0]) || !validIdentifier(key[1]) ||
			!validIdentifier(key[2]) || !validFields(rule.Fields) {
			return fmt.Errorf("invalid identifiers or fields in rule %d", i+1)
		}
		if rule.Effect != "review" && rule.Effect != "allow" {
			return fmt.Errorf("rule %d requires effect allow or review", i+1)
		}
		if seen[key] {
			return fmt.Errorf("duplicate agent/tool/destination in rule %d", i+1)
		}
		seen[key] = true
	}
	return nil
}

func (r Request) Validate() error {
	if !validIdentifier(r.ID) || !validIdentifier(r.Agent) || !validIdentifier(r.Tool) ||
		!validIdentifier(r.Destination) || !validFields(r.Fields) {
		return errors.New("request requires valid identifiers and a unique fields array")
	}
	return nil
}

func (p Policy) Evaluate(r Request) Decision {
	if p.Validate() != nil {
		return Decision{"deny", "invalid-policy"}
	}
	if r.Validate() != nil {
		return Decision{"deny", "invalid-request"}
	}
	for _, rule := range p.Rules {
		if rule.Agent != r.Agent || rule.Tool != r.Tool || rule.Destination != r.Destination {
			continue
		}
		for _, field := range r.Fields {
			if !slices.Contains(rule.Fields, field) {
				return Decision{"deny", "field-outside-allowlist"}
			}
		}
		if rule.Effect == "review" {
			return Decision{"review", "human-review-required"}
		}
		return Decision{"allow", "matched-policy"}
	}
	return Decision{"deny", "no-matching-rule"}
}

func Compare(baseline, candidate Policy, r Request) Delta {
	before, after := baseline.Evaluate(r), candidate.Evaluate(r)
	rank := map[string]int{"deny": 0, "review": 1, "allow": 2}
	return Delta{r.ID, before, after, rank[after.Outcome] > rank[before.Outcome]}
}
