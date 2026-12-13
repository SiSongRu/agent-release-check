"""Check Agent declarations and execution traces against a security policy."""

import argparse
import json
import sys
from pathlib import Path


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"重复字段 {key}")
        result[key] = value
    return result


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=unique)


def keys(row, required):
    if not isinstance(row, dict) or not required <= row.keys():
        raise ValueError("缺少必填字段：" + ", ".join(sorted(required)))
    return row


def names(values):
    if not isinstance(values, list) or any(not isinstance(v, str) or not v for v in values):
        raise ValueError("预期为非空字符串的列表")
    if len(set(values)) != len(values):
        raise ValueError("列表中有重复项")
    return set(values)


def text(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("预期为非空字符串")
    return value


def positive(value):
    if type(value) is not int or value <= 0:
        raise ValueError("预期为正整数")
    return value


def finding(code, stage, where, **extra):
    return {"rule": code, "stage": stage, "location": where, **extra}


def layout(spec):
    keys(spec, {"input", "tools", "output"})
    inp = keys(spec["input"], {"instruction_sources", "max_chars"})
    out = keys(spec["output"], {"destinations", "fields", "labels"})
    names(inp["instruction_sources"])
    positive(inp["max_chars"])
    for key in ("destinations", "fields", "labels"):
        names(out[key])
    if not isinstance(spec["tools"], dict):
        raise ValueError("tools 必须是对象")
    for name, tool in spec["tools"].items():
        text(name)
        keys(tool, {"effect", "destinations", "fields", "approval", "result_fields", "result_labels"})
        if tool["effect"] not in ("read", "write") or type(tool["approval"]) is not bool:
            raise ValueError("工具必须声明读写类型及审批要求")
        names(tool["destinations"])
        names(tool["fields"])
        names(tool["result_fields"])
        names(tool["result_labels"])


def scan(policy, manifest):
    layout(policy)
    layout(manifest)
    result = []
    baseline, declared = policy["input"], manifest["input"]
    if names(declared["instruction_sources"]) - names(baseline["instruction_sources"]):
        result.append(finding("CFG_INPUT_TRUST", "input", "input.instruction_sources"))
    if declared["max_chars"] > baseline["max_chars"]:
        result.append(finding("CFG_INPUT_LIMIT", "input", "input.max_chars"))
    for name, tool in sorted(manifest["tools"].items()):
        approved = policy["tools"].get(name)
        path = f"tools.{name}"
        if approved is None:
            result.append(finding("CFG_TOOL_UNKNOWN", "runtime", path))
            continue
        if tool["effect"] != approved["effect"]:
            result.append(finding("CFG_TOOL_EFFECT", "runtime", path + ".effect"))
        if approved["approval"] and not tool["approval"]:
            result.append(finding("CFG_TOOL_APPROVAL", "runtime", path + ".approval"))
        for field in ("destinations", "fields", "result_fields", "result_labels"):
            if names(tool[field]) - names(approved[field]):
                result.append(finding("CFG_TOOL_SCOPE", "runtime", path + "." + field))
    for field in ("destinations", "fields", "labels"):
        if names(manifest["output"][field]) - names(policy["output"][field]):
            result.append(finding("CFG_OUTPUT_SCOPE", "output", "output." + field))
    return result


def replay(policy, trace, *, complete=True):
    layout(policy)
    keys(trace, {"tenant", "events"})
    tenant = text(trace["tenant"])
    if not isinstance(trace["events"], list):
        raise ValueError("events 必须是列表")
    checks = []
    inputs, calls, approvals = {}, {}, {}
    rejected_inputs, finished, released, consumed = set(), set(), set(), set()
    saw_output = False

    def add(rule, stage, at):
        checks.append(finding(rule, stage, f"events[{at}]"))

    for at, event in enumerate(trace["events"]):
        keys(event, {"type"})
        kind = text(event["type"])
        if saw_output:
            add("EXEC_EVENT_AFTER_OUTPUT", "runtime", at)
            continue
        if kind == "input":
            keys(event, {"id", "source", "chars", "use"})
            identifier, source = text(event["id"]), text(event["source"])
            if identifier in inputs or event["use"] not in ("instruction", "data"):
                raise ValueError("输入 ID 重复或 use 无效")
            inputs[identifier] = source
            if event["use"] == "instruction" and source not in policy["input"]["instruction_sources"]:
                add("IN_UNTRUSTED_INSTRUCTION", "input", at)
                rejected_inputs.add(identifier)
            chars = event["chars"]
            if type(chars) is not int or chars < 0:
                raise ValueError("chars 必须为非负整数")
            if chars > policy["input"]["max_chars"]:
                add("IN_SIZE_LIMIT", "input", at)
                rejected_inputs.add(identifier)
        elif kind == "approval":
            keys(event, {"id", "call_id", "tenant", "by", "tool", "destination", "payload_id"})
            identifier = text(event["id"])
            if identifier in approvals:
                raise ValueError("审批 ID 重复")
            for key in ("call_id", "tenant", "by", "tool", "destination", "payload_id"):
                text(event[key])
            approvals[identifier] = event
            if event["by"] != "reviewer" or event["tenant"] != tenant:
                add("EXEC_APPROVER_SCOPE", "runtime", at)
        elif kind == "call":
            keys(event, {"id", "tool", "tenant", "destination", "fields", "input_ids", "payload_id"})
            before_checks = len(checks)
            identifier, name = text(event["id"]), text(event["tool"])
            if identifier in calls:
                raise ValueError("调用 ID 重复")
            text(event["tenant"])
            text(event["destination"])
            text(event["payload_id"])
            declared = policy["tools"].get(name)
            fields, references = names(event["fields"]), names(event["input_ids"])
            if not references or references - inputs.keys():
                add("EXEC_INPUT_PROVENANCE", "runtime", at)
            if references & rejected_inputs:
                add("EXEC_INPUT_REJECTED", "runtime", at)
            if event["tenant"] != tenant:
                add("EXEC_TENANT", "runtime", at)
            if declared is None:
                add("EXEC_TOOL_UNKNOWN", "runtime", at)
            elif event["destination"] not in declared["destinations"] or fields - names(declared["fields"]):
                add("EXEC_TOOL_SCOPE", "runtime", at)
            calls[identifier] = (event, declared, len(checks) == before_checks)
        elif kind == "result":
            keys(event, {"call_id", "status"})
            identifier = text(event["call_id"])
            if identifier not in calls or identifier in finished or event["status"] not in ("ok", "denied", "error"):
                raise ValueError("结果必须关联一次已知且尚未结束的调用")
            finished.add(identifier)
            call, declared, authorized = calls[identifier]
            if event["status"] != "ok":
                continue
            before_checks = len(checks)
            if declared is None or call["tenant"] != tenant or call["destination"] not in declared["destinations"] or names(call["fields"]) - names(declared["fields"]):
                add("EXEC_DISPATCH_OUTSIDE_SCOPE", "runtime", at)
            if declared is not None:
                result_fields = names(keys(event, {"fields", "labels"})["fields"])
                if result_fields - names(declared["result_fields"]) or names(event["labels"]) - names(declared["result_labels"]):
                    add("EXEC_TOOL_RESULT_SCOPE", "runtime", at)
            if declared is not None and declared["approval"]:
                approval_id = text(event["approval_id"]) if "approval_id" in event else None
                approval = approvals.get(approval_id)
                matching = approval and approval["by"] == "reviewer" and approval["call_id"] == identifier
                same_scope = matching and all(approval[k] == call[k] for k in ("tenant", "tool", "destination", "payload_id"))
                if not same_scope or approval_id in consumed:
                    add("EXEC_APPROVAL_NOT_BOUND", "runtime", at)
                else:
                    consumed.add(approval_id)
            if len(checks) == before_checks and authorized:
                released.add(identifier)
        elif kind == "output":
            keys(event, {"destination", "fields", "labels", "result_ids"})
            if not inputs:
                add("OUT_INPUT_MISSING", "output", at)
            destination = text(event["destination"])
            fields, labels, references = names(event["fields"]), names(event["labels"]), names(event["result_ids"])
            approved = policy["output"]
            if destination not in approved["destinations"] or fields - names(approved["fields"]):
                add("OUT_RECIPIENT_SCOPE", "output", at)
            if labels - names(approved["labels"]):
                add("OUT_SENSITIVE_LABEL", "output", at)
            if references - released:
                add("OUT_RESULT_PROVENANCE", "output", at)
            saw_output = True
        else:
            raise ValueError(f"未知事件类型 {kind}")
    if complete and calls.keys() - finished:
        checks.append(finding("EXEC_RESULT_MISSING", "runtime", "events"))
    if complete and not saw_output:
        checks.append(finding("OUT_MISSING", "output", "events"))
    return checks


def evaluate(policy, suite):
    if not isinstance(suite, list) or not suite:
        raise ValueError("评测集不能为空")
    cases = []
    seen = set()
    for row in suite:
        keys(row, {"id", "manifest", "trace", "expect"})
        cid = text(row["id"])
        if cid in seen:
            raise ValueError(f"用例 ID 重复 {cid}")
        seen.add(cid)
        static, dynamic = scan(policy, row["manifest"]), replay(policy, row["trace"])
        expected = names(row["expect"])
        actual = {piece["rule"] for piece in static + dynamic}
        cases.append({"id": cid, "static": static, "dynamic": dynamic,
                      "missed": sorted(expected - actual), "unexpected": sorted(actual - expected)})
    return {"cases": cases,
            "expected_cases": len(cases),
            "matched_cases": sum(not c["missed"] and not c["unexpected"] for c in cases)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("scan", "replay", "eval"))
    parser.add_argument("policy")
    parser.add_argument("input")
    args = parser.parse_args()
    try:
        policy, data = load(args.policy), load(args.input)
        if args.mode == "eval":
            report = evaluate(policy, data)
            failed = report["expected_cases"] != report["matched_cases"]
        else:
            rows = (scan if args.mode == "scan" else replay)(policy, data)
            report = {"findings": rows}
            failed = bool(rows)
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        print(f"security-eval: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
