# Agent 安全评测

以多租户安全工单为例，从声明、实际执行和返回结果三处检查 Agent。输入来源、工具权限和结果用途都有可追查的规则编号。

[交互演示 HTML](docs/index.html) · [项目总览图](docs/overview.png) · [组织侧策略](examples/security/policy.json) · [带预期结果的评测用例](examples/security/suite.json)

## 静态检查和动态检查

| 环节 | 静态检查 | 动态检查 |
| --- | --- | --- |
| 输入 | 允许哪些来源提供指令，输入长度上限 | 本次输入来源、资料是否被作为指令使用、工具调用用了哪些输入 |
| 执行 | 工具读写类型、字段、目的地和审批要求 | 当前租户、调用范围、审批是否绑定实际参数、工具结果的字段与标签 |
| 输出 | 允许的接收方、字段和数据标签 | 本次响应的接收方与标签、引用的工具结果是否已通过检查 |

## 运行

```sh
python3 security_eval.py scan examples/security/policy.json examples/security/candidate.json
python3 security_eval.py replay examples/security/policy.json examples/security/trace.json
python3 security_eval.py eval examples/security/policy.json examples/security/suite.json
```

`scan` 比较应用声明与组织策略。`replay` 检查已记录的事件。`eval` 对照人工标注的规则编号输出漏检和非预期告警。示例前两条命令会检出问题并返回 `1`，第三条命令在结果符合标注时返回 `0`。

```sh
python3 -m examples.security.live_run
python3 -m examples.security.live_run --outdated-approval
```

第二条命令模拟工单摘要在审批后被修改。运行时按实际参数计算指纹，拦截写入，工单数为零。使用 [Runtime](runtime.py) 接入自己的工具时，租户、审批人、数据标签由可信应用提供。审计只记录字段名、标签和关联 ID。这套规则检查声明和结构化事件，内容识别、身份认证与工具幂等由接入方提供。

Python 3.10+ · `python3 -m unittest -v` · [MIT](LICENSE)  
原 Go 工单回放入口保留在 [cmd/release-check](cmd/release-check)。
