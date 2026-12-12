package workbench

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	policy "github.com/SiSongRu/agent-release-check"
)

type Principal struct {
	Tenant string
	Role   string
}

type Signal struct {
	Check   string `json:"check"`
	Status  string `json:"status"`
	Summary string `json:"summary"`
}

// Provider returns observations for an authenticated tenant's service.
type Provider interface {
	ID() string
	Inspect(tenant, service string) (Signal, error)
}

type Inspection struct {
	Tenant   string   `json:"tenant"`
	Service  string   `json:"service"`
	Signals  []Signal `json:"signals"`
	Warnings []string `json:"unavailable_checks"`
	Ticket   *Draft   `json:"ticket_draft,omitempty"`
}

type Draft struct {
	ID      string `json:"id"`
	Summary string `json:"summary"`
}

type Review struct {
	// Approved must come from the application's review flow.
	Approved bool
	DraftID  string
}

type Ticket struct {
	ID      string `json:"id"`
	Tenant  string `json:"tenant"`
	Service string `json:"service"`
	Summary string `json:"summary"`
}

type Service struct {
	policy    policy.Policy
	providers []Provider
	mu        sync.Mutex
	tickets   map[string]Ticket
}

func New(providers ...Provider) *Service {
	rules := []policy.Rule{
		{Agent: "analyst", Tool: "inspect", Destination: "security", Fields: []string{"status", "summary"}, Effect: "allow"},
		{Agent: "reviewer", Tool: "inspect", Destination: "security", Fields: []string{"status", "summary"}, Effect: "allow"},
		{Agent: "reviewer", Tool: "ticket", Destination: "work-orders", Fields: []string{"summary"}, Effect: "review"},
	}
	return &Service{
		policy: policy.Policy{Rules: rules}, providers: append([]Provider(nil), providers...),
		tickets: make(map[string]Ticket),
	}
}

func (s *Service) Inspect(principal Principal, service string) (Inspection, error) {
	access := s.policy.Evaluate(policy.Request{
		ID: "inspect", Agent: principal.Role, Tool: "inspect",
		Destination: "security", Fields: []string{"status", "summary"},
	})
	if strings.TrimSpace(principal.Tenant) == "" || strings.TrimSpace(service) == "" || access.Outcome != "allow" {
		return Inspection{}, errors.New("inspection is not authorized")
	}
	result := Inspection{Tenant: principal.Tenant, Service: service, Signals: []Signal{}, Warnings: []string{}}
	var warnings []string
	for _, provider := range s.providers {
		signal, err := provider.Inspect(principal.Tenant, service)
		if err != nil {
			result.Warnings = append(result.Warnings, provider.ID())
			continue
		}
		result.Signals = append(result.Signals, signal)
		if signal.Status == "needs-review" {
			warnings = append(warnings, signal.Check)
		}
	}
	if len(result.Signals) == 0 {
		return Inspection{}, errors.New("no checks available for the tenant and service")
	}
	if len(warnings) > 0 {
		body, err := json.Marshal(result)
		if err != nil {
			return Inspection{}, err
		}
		digest := sha256.Sum256(body)
		result.Ticket = &Draft{
			ID:      hex.EncodeToString(digest[:]),
			Summary: "Review " + strings.Join(warnings, ", ") + " for " + service,
		}
	}
	return result, nil
}

func (s *Service) OpenTicket(principal Principal, service string, review Review) (Ticket, error) {
	access := s.policy.Evaluate(policy.Request{
		ID: "ticket", Agent: principal.Role, Tool: "ticket",
		Destination: "work-orders", Fields: []string{"summary"},
	})
	if access.Outcome != "review" || !review.Approved || review.DraftID == "" {
		return Ticket{}, errors.New("a reviewer must approve the draft")
	}
	result, err := s.Inspect(principal, service)
	if err != nil {
		return Ticket{}, err
	}
	if result.Ticket == nil || result.Ticket.ID != review.DraftID {
		return Ticket{}, errors.New("approval does not match the current draft")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.tickets[review.DraftID]; ok {
		return existing, nil
	}
	ticket := Ticket{
		ID: fmt.Sprintf("OPS-%03d", len(s.tickets)+1), Tenant: principal.Tenant,
		Service: service, Summary: result.Ticket.Summary,
	}
	s.tickets[review.DraftID] = ticket
	return ticket, nil
}
