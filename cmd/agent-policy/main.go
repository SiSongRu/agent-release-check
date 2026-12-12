package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	agentpolicy "github.com/SiSongRu/agent-release-check"
)

func read[T any](path string) (T, error) {
	var zero T
	file, err := os.Open(path)
	if err != nil {
		return zero, err
	}
	defer file.Close()
	value, err := agentpolicy.Decode[T](file)
	if err != nil {
		return value, fmt.Errorf("%s: %w", path, err)
	}
	return value, nil
}

func run(args []string, output io.Writer) (int, error) {
	flags := flag.NewFlagSet("agent-policy", flag.ContinueOnError)
	baselinePath := flags.String("baseline", "", "baseline policy JSON")
	candidatePath := flags.String("candidate", "", "candidate policy JSON")
	requestsPath := flags.String("requests", "", "recorded requests JSON")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, nil
		}
		return 2, err
	}
	if *baselinePath == "" || *candidatePath == "" || *requestsPath == "" || flags.NArg() != 0 {
		return 2, errors.New("provide -baseline, -candidate, and -requests")
	}
	baseline, err := read[agentpolicy.Policy](*baselinePath)
	if err != nil {
		return 2, err
	}
	if err := baseline.Validate(); err != nil {
		return 2, fmt.Errorf("baseline: %w", err)
	}
	candidate, err := read[agentpolicy.Policy](*candidatePath)
	if err != nil {
		return 2, err
	}
	if err := candidate.Validate(); err != nil {
		return 2, fmt.Errorf("candidate: %w", err)
	}
	requests, err := read[[]agentpolicy.Request](*requestsPath)
	if err != nil {
		return 2, err
	}
	if len(requests) == 0 {
		return 2, errors.New("provide at least one recorded request")
	}

	seen := make(map[string]bool, len(requests))
	deltas := make([]agentpolicy.Delta, 0, len(requests))
	exit := 0
	for i, request := range requests {
		if err := request.Validate(); err != nil {
			return 2, fmt.Errorf("request %d: %w", i+1, err)
		}
		if seen[request.ID] {
			return 2, fmt.Errorf("duplicate request ID at row %d", i+1)
		}
		seen[request.ID] = true
		delta := agentpolicy.Compare(baseline, candidate, request)
		deltas = append(deltas, delta)
		if delta.Expanded {
			exit = 1
		}
	}
	encoder := json.NewEncoder(output)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(deltas); err != nil {
		return 2, err
	}
	return exit, nil
}

func main() {
	code, err := run(os.Args[1:], os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agent-policy:", err)
	}
	os.Exit(code)
}
