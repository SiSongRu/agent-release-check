package workbench

import (
	"errors"
	"testing"
)

type sampleProvider struct{}

func (sampleProvider) ID() string { return "api-access" }

func (sampleProvider) Inspect(tenant, service string) (Signal, error) {
	if (tenant != "north" && tenant != "south") || service != "support" {
		return Signal{}, errors.New("unavailable")
	}
	return Signal{"api-access", "needs-review", "Missing owner"}, nil
}

func TestApprovalIsScopedAndIdempotent(t *testing.T) {
	s := New(sampleProvider{})
	observer := Principal{"north", "analyst"}
	report, err := s.Inspect(observer, "support")
	if err != nil || report.Ticket == nil {
		t.Fatalf("unexpected report %+v, %v", report, err)
	}
	approval := Review{true, report.Ticket.ID}
	if _, err := s.OpenTicket(observer, "support", approval); err == nil {
		t.Fatal("analyst should be unable to approve")
	}
	if _, err := s.OpenTicket(Principal{"south", "reviewer"}, "support", approval); err == nil {
		t.Fatal("a different tenant must not reuse approval")
	}
	reviewer := Principal{"north", "reviewer"}
	first, err := s.OpenTicket(reviewer, "support", approval)
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.OpenTicket(reviewer, "support", approval)
	if err != nil || first != second {
		t.Fatalf("unexpected second ticket %+v, %v", second, err)
	}
}

func TestNoFixtureForUnknownTenant(t *testing.T) {
	if _, err := New(sampleProvider{}).Inspect(Principal{"other", "reviewer"}, "support"); err == nil {
		t.Fatal("expected no checks for unknown tenant")
	}
}
