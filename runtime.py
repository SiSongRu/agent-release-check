"""Policy checks at the boundaries of a single, synchronous Agent run."""

from copy import deepcopy
from hashlib import sha256
import json

from security_eval import replay, scan


def fingerprint(arguments):
    if not isinstance(arguments, dict) or not all(isinstance(key, str) for key in arguments):
        raise ValueError("工具参数必须为 JSON 对象")
    payload = json.dumps(arguments, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return sha256(payload.encode()).hexdigest()


class Runtime:
    """The application supplies trusted tenant, source labels and tool adapters.

    Tool adapters perform a declared operation and return the field names and
    classifications of their response. A write adapter must enforce its own
    idempotency using the supplied call ID.
    """

    def __init__(self, policy, manifest, tenant):
        self.policy = deepcopy(policy)
        self.manifest = deepcopy(manifest)
        self.trace = {"tenant": tenant, "events": []}
        findings = scan(self.policy, self.manifest)
        if findings:
            raise ValueError(f"声明检查未通过：{findings[0]['rule']}")

    def event(self, event):
        events = self.trace["events"]
        trial = {"tenant": self.trace["tenant"], "events": [*events, event]}
        last = f"events[{len(events)}]"
        # Check both the deployment declaration and the organization policy.
        findings = [f for policy in (self.policy, self.manifest)
                    for f in replay(policy, trial, complete=False) if f["location"] == last]
        events.append(deepcopy(event))
        return {f["rule"] for f in findings}

    def dispatch(self, call, arguments, adapter, *, approval_id=None):
        arguments = deepcopy(arguments)
        call = {**call, "type":"call", "payload_id":fingerprint(arguments), "fields":sorted(arguments)}
        denied = self.event(call)
        base = {"type": "result", "call_id": call["id"]}
        # Validate approval and operation scope before invoking the real adapter.
        planned = {**base, "status": "ok", "fields": [], "labels": []}
        if approval_id is not None:
            planned["approval_id"] = approval_id
        events = self.trace["events"]
        at = f"events[{len(events)}]"
        trial = {"tenant": self.trace["tenant"], "events": [*events, planned]}
        for policy in (self.policy, self.manifest):
            denied.update(f["rule"] for f in replay(policy, trial, complete=False) if f["location"] == at)
        if denied:
            self.event({**base, "status": "denied", "decision_rules": sorted(denied)})
            return {"status": "denied", "rules": sorted(denied)}
        try:
            metadata, result = adapter(deepcopy(call), arguments)
        except Exception:
            self.event({**base, "status": "error"})
            return {"status": "error"}
        blocked = self.event({**planned, "fields": metadata["fields"], "labels": metadata["labels"]})
        if blocked:
            return {"status": "withheld", "rules": sorted(blocked)}
        return {"status": "ok", "value": result}

    def respond(self, metadata, response):
        denied = self.event({**metadata, "type":"output"})
        if denied:
            return {"status": "withheld", "rules": sorted(denied)}
        return {"status": "ok", "value": response}
