"""Execute a synthetic work-order flow through the runtime gate."""

import argparse
import json
from pathlib import Path

from runtime import Runtime, fingerprint
from security_eval import load, replay


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--outdated-approval", action="store_true")
    args = parser.parse_args()
    directory = Path(__file__).parent
    policy = load(directory / "policy.json")
    runtime = Runtime(policy, policy, "north")
    runtime.event({"type":"input","id":"operator","source":"user","chars":38,"use":"instruction"})
    runtime.event({"type":"input","id":"runbook","source":"knowledge-document","chars":72,"use":"data"})

    arguments = {"summary":"Check owner for the export endpoint"}
    payload_id = fingerprint(arguments)
    runtime.event({"type":"approval","id":"review-1","call_id":"create-1","tenant":"north","by":"reviewer",
                   "tool":"open_ticket","destination":"ticket-store","payload_id":payload_id})
    if args.outdated_approval:
        arguments["summary"] = "Check owner and schedule a follow-up"
    tickets = {}

    def open_ticket(call, data):
        ticket = tickets.setdefault(call["id"], {"id":"OPS-001","summary":data["summary"]})
        return {"fields":["ticket_id"],"labels":["internal"]}, ticket["id"]

    result = runtime.dispatch({"id":"create-1","tool":"open_ticket","tenant":"north",
                               "destination":"ticket-store","input_ids":["operator","runbook"]},
                              arguments, open_ticket, approval_id="review-1")
    references = ["create-1"] if result["status"] == "ok" else []
    response = runtime.respond({"destination":"requester","fields":["status"],"labels":["internal"],
                                "result_ids":references}, result["status"])
    print(json.dumps({"tool":result,"response":response,"tickets_written":len(tickets),
                      "audit":replay(policy,runtime.trace),"trace":runtime.trace}, ensure_ascii=False, indent=2))
    return int(result["status"] != "ok")


if __name__ == "__main__":
    raise SystemExit(main())
