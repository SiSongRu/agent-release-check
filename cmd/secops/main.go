package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"

	policy "github.com/SiSongRu/agent-release-check"
	"github.com/SiSongRu/agent-release-check/workbench"
)

type fixtureRow struct {
	Tenant  string             `json:"tenant"`
	Service string             `json:"service"`
	Signals []workbench.Signal `json:"signals"`
}

type adapter struct {
	check string
	rows  []fixtureRow
}

func (a adapter) ID() string { return a.check }

func (a adapter) Inspect(tenant, service string) (workbench.Signal, error) {
	for _, row := range a.rows {
		if row.Tenant == tenant && row.Service == service {
			for _, item := range row.Signals {
				if item.Check == a.check {
					return item, nil
				}
			}
		}
	}
	return workbench.Signal{}, errors.New("check unavailable")
}

func run() error {
	tenant := flag.String("tenant", "north", "synthetic tenant")
	serviceName := flag.String("service", "support", "synthetic service")
	role := flag.String("role", "analyst", "demo role, analyst or reviewer")
	fixture := flag.String("fixture", "examples/checks.json", "synthetic check results")
	approval := flag.String("approve", "", "reviewer approval for a displayed draft ID")
	flag.Parse()
	input, err := os.Open(*fixture)
	if err != nil {
		return err
	}
	defer input.Close()
	rows, err := policy.Decode[[]fixtureRow](input)
	if err != nil {
		return err
	}
	service := workbench.New(adapter{"api-access", rows}, adapter{"storage-encryption", rows})
	principal := workbench.Principal{Tenant: *tenant, Role: *role}
	output := json.NewEncoder(os.Stdout)
	output.SetIndent("", "  ")
	if *approval != "" {
		ticket, err := service.OpenTicket(principal, *serviceName, workbench.Review{Approved: true, DraftID: *approval})
		if err != nil {
			return err
		}
		return output.Encode(ticket)
	}
	report, err := service.Inspect(principal, *serviceName)
	if err != nil {
		return err
	}
	return output.Encode(report)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "secops:", err)
		os.Exit(1)
	}
}
