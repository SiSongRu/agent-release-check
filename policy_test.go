package agentpolicy

import (
	"strings"
	"testing"
)

func TestPolicyDecisions(t *testing.T) {
	policy := Policy{[]Rule{{"support", "lookup", "internal", []string{"case_id"}, "review"}}}
	cases := []struct {
		name string
		req  Request
		want Decision
	}{
		{"review", Request{"a", "support", "lookup", "internal", []string{"case_id"}}, Decision{"review", "human-review-required"}},
		{"field", Request{"b", "support", "lookup", "internal", []string{"email"}}, Decision{"deny", "field-outside-allowlist"}},
		{"destination", Request{"c", "support", "lookup", "partner", []string{}}, Decision{"deny", "no-matching-rule"}},
		{"malformed", Request{"d", "support", "lookup", "internal", nil}, Decision{"deny", "invalid-request"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := policy.Evaluate(tc.req); got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestCompareFlagsReviewRemoval(t *testing.T) {
	rule := Rule{"support", "export", "internal", []string{"case_id"}, "review"}
	baseline := Policy{[]Rule{rule}}
	rule.Effect = "allow"
	candidate := Policy{[]Rule{rule}}
	req := Request{"a", "support", "export", "internal", []string{"case_id"}}
	if got := Compare(baseline, candidate, req); !got.Expanded || got.Candidate.Outcome != "allow" {
		t.Fatalf("expected expanded access, got %+v", got)
	}
	if Compare(candidate, baseline, req).Expanded {
		t.Fatal("restricting access should pass")
	}
}

func TestRejectInvalidPolicy(t *testing.T) {
	rule := Rule{"a", "b", "c", []string{}, "allow"}
	if err := (Policy{[]Rule{rule, rule}}).Validate(); err == nil {
		t.Fatal("expected duplicate rule error")
	}
	if _, err := Decode[Policy](strings.NewReader(`{"rules": [], "typo": true}`)); err == nil {
		t.Fatal("expected unknown-field error")
	}
}
