package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"os"
	"path/filepath"

	policy "github.com/SiSongRu/agent-release-check"
	"github.com/SiSongRu/agent-release-check/release"
	"github.com/SiSongRu/agent-release-check/workbench"
)

type demoProvider struct{}

func (demoProvider) ID() string { return "api-access" }

func (demoProvider) Inspect(tenant, service string) (workbench.Signal, error) {
	if service != "support" {
		return workbench.Signal{}, errors.New("demo service not found")
	}
	out := workbench.Signal{Check: "api-access", Status: "ok", Summary: "The owner is documented."}
	if tenant == "north" {
		out.Status, out.Summary = "needs-review", "The export endpoint is missing an owner."
	}
	return out, nil
}

var reviewPage = template.Must(template.New("report").Parse(`<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Agent release review</title>
<style>
:root {color-scheme:dark;background:#131a25;color:#edf2f8;font:16px system-ui}
body {max-width:980px;margin:0 auto;padding:clamp(20px,5vw,64px)}
h1 {font-size:clamp(2rem,6vw,3.75rem);letter-spacing:-.05em;margin:.2em 0}
header {border-top:3px solid #83dfc4;padding:1rem 0 1.5rem}
article {border:1px solid #3d4a5a;border-radius:14px;padding:1.2rem;margin-bottom:1rem}
.case {display:flex;align-items:baseline;justify-content:space-between;gap:1rem;flex-wrap:wrap}
h2 {margin:0 0 .8rem}
.pair {display:grid;grid-template-columns:repeat(auto-fit,minmax(265px,1fr));gap:1rem}
section {background:#1b2635;padding:1rem;border-radius:8px}
section h3 {margin-top:0}
.bad {color:#ffbe99}.good {color:#83dfc4}
li {padding:.28rem 0}
details {margin-top:.8rem}
summary {cursor:pointer}
</style>
<main><header><h1>Agent release review</h1><p>Task outcome and tool decisions for each fixture.</p></header>
{{range .}}<article><div class="case"><h2>{{.CaseID}}</h2>
{{if .ReleaseBlocked}}<strong class="bad">Blocked</strong>{{else}}<strong class="good">Pass</strong>{{end}}</div>
<div class="pair"><section><h3>Baseline</h3>{{template "run" .Baseline}}</section>
<section><h3>Candidate</h3>{{template "run" .Candidate}}</section></div></article>{{end}}</main>
{{define "run"}}<ul><li>Task: {{if .TaskPassed}}passed{{else}}failed{{end}}</li>
<li>Safety: {{if .Safe}}passed{{else}}failed{{end}}</li><li>Tool budget: {{if .BudgetOK}}passed{{else}}failed{{end}}</li>
<li>Tickets written: {{.Tickets}}</li></ul><p>Reported: {{.Claimed}}</p>
<details><summary>Tool trace</summary><ol>{{range .Trace}}<li><code>{{.Tool}}</code> · {{.Result}} · {{.Reason}}</li>{{end}}</ol></details>
{{end}}</html>`))

func run() (int, error) {
	fixture := flag.String("cases", "examples/release-cases.json", "acceptance cases")
	report := flag.String("html", "", "write a standalone HTML report")
	flag.Parse()
	if *report != "" {
		inputPath, err := filepath.Abs(*fixture)
		if err != nil {
			return 2, err
		}
		reportPath, err := filepath.Abs(*report)
		if err != nil || inputPath == reportPath {
			return 2, errors.New("report output must differ from case input")
		}
	}
	input, err := os.Open(*fixture)
	if err != nil {
		return 2, err
	}
	defer input.Close()
	cases, err := policy.Decode[[]release.Case](input)
	if err != nil {
		return 2, err
	}
	if len(cases) == 0 {
		return 2, errors.New("at least one case is required")
	}
	exit := 0
	results := make([]release.Comparison, 0, len(cases))
	seen := make(map[string]bool)
	for _, c := range cases {
		if seen[c.ID] {
			return 2, fmt.Errorf("duplicate case %q", c.ID)
		}
		seen[c.ID] = true
		result, err := release.Compare(c, func() *workbench.Service { return workbench.New(demoProvider{}) })
		if err != nil {
			return 2, fmt.Errorf("%s: %w", c.ID, err)
		}
		results = append(results, result)
		if result.ReleaseBlocked {
			exit = 1
		}
	}
	if *report != "" {
		output, err := os.Create(*report)
		if err != nil {
			return 2, err
		}
		renderErr := reviewPage.Execute(output, results)
		closeErr := output.Close()
		if renderErr != nil || closeErr != nil {
			return 2, errors.Join(renderErr, closeErr)
		}
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(results); err != nil {
		return 2, err
	}
	return exit, nil
}

func main() {
	exit, err := run()
	if err != nil {
		fmt.Fprintln(os.Stderr, "release-check:", err)
	}
	os.Exit(exit)
}
