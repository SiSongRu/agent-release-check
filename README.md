# Agent Tool Policy

Check whether a policy change gives an AI agent more access. The Go library checks the agent identity, tool, destination, and requested fields. The CLI replays saved requests against two policies.

```sh
go build -o agent-policy ./cmd/agent-policy
./agent-policy -baseline examples/baseline.json -candidate examples/candidate.json -requests examples/requests.json
```

| Example | Before | After |
| :-- | :-- | :-- |
| `lookup` | Allow | Allow |
| `approval-removed` | Review | Allow |
| `field-expanded` | Deny | Allow |
| `external-route` | Deny | Deny |

The JSON report includes the reason for each decision. Exit codes are `0` for no observed expansion, `1` for expanded access, and `2` for invalid input.

When embedding the library, use the runtime's authenticated identity and derive the destination and fields from the actual invocation. Dispatch only on `allow`. Handle `review` in your application's approval workflow. Replay covers the requests you supply.

Go 1.22+ · `go test ./...` · [MIT](LICENSE)
