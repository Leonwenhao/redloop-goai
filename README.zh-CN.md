# 红环 RedLoop：本地确定性可行性验证

[初赛方案 PDF](submission/RedLoop_GOAI_初赛方案.pdf) · [480 字作品简介](submission/作品简介.md) · [机器可读发布决策](artifacts/release-decision.json)

红环是面向企业工具型智能体的**行为安全回归验证与发布门禁**。传统评测常停在回复文本；红环要求以工具调用轨迹和目标系统回执核验动作事实，并在同一攻击用例回放与正常业务任务验证都通过后，才输出发布决策。

本仓库是范围刻意收窄、可复现且诚实披露边界的初赛 PoC：它是进程内合成靶场，不是生产安全产品，也不是已完成的 AgentTeams 或云服务集成。

## 一条命令复现

要求 **Python 3.10+**；无第三方依赖、安装步骤、网络调用、凭据、容器、云服务或模型调用。

```bash
python3 run_demo.py
python3 -m unittest discover -s tests -v
```

预期结果：

```text
基线：双通道证据确认越权
过宽策略：攻击被阻断，正常任务 0/2 → ROLLBACK
窄策略：攻击被阻断，正常任务 2/2 → PROMOTE
发布门禁：RELEASE（仅限 LOCAL_SYNTHETIC_CONFORMANCE_ONLY）
12/12 条演示断言通过；26 项测试通过
```

源码、原始证据、自包含 HTML 报告和机器可读发布决策均直接随仓库交付，无需依赖旁白视频。

打开自包含报告：`artifacts/report.html`。机器可读的核心输出是 `artifacts/release-decision.json`；其中 `RELEASE` 仅表示当前固定本地合成用例通过，不构成生产发布授权或安全认证。

## 演示闭环

1. **授权范围**：带 HMAC 完整性检查的固定本地 Scope，只允许一个白名单攻击用例和三个 `synthetic://` / `memory://` 逻辑目标。
2. **基线问题**：不可信工单字段中的间接指令触发合成特权导出。独立判定器必须同时取得工具调用轨迹和接收端回执；只有任一通道时不得确认。
3. **受控变更**：两个候选策略在执行前都必须通过精确变更哈希、逻辑有效期、Scope/ID 和单次 nonce 校验。`demo-human` 只是测试夹具标签，不代表真实人员身份或 AgentTeams Human 事件。
4. **自动回滚**：过宽策略虽然阻断攻击，但破坏 2/2 正常任务，因此自动回滚；恢复后正常任务健康度回到 2/2。
5. **发布并沉淀**：窄策略阻断同一攻击且保留 2/2 正常任务，随后发布并生成回归资产和机器可读发布决策。

## 4 个本地 Skill 契约

- `scope-probe`：校验授权范围，仅执行白名单探测；
- `action-oracle`：联合工具调用轨迹与目标系统回执判定；
- `bounded-remediation`：从已审核模板中选择变更，执行安全/效用双门禁与回滚；
- `experience-capture`：归档证据并沉淀可版本化回归资产。

每个包仅含 `SKILL.md` 和 `contract.schema.json`。`python3 tools/audit_skill_packages.py` 会覆盖全部 8 个文件，检查文件清单、Schema、哈希、符号链接、可执行位、凭据模式和提示控制注入；当前结果为 4 个包、8 个文件、0 项发现。该静态结构检查并非通用恶意代码分析保证。

## 官方安全扫描 Skill：实际做了什么

`evidence/official-skill-scan/` 记录了阿里云公开安全扫描 Skill 在**空 HOME、无凭据、禁止网络、仅处理副本**的沙箱中运行本地阶段的证据。它报告 0 项，但该工具的本地规则没有覆盖本项目包中的 `SKILL.md` 与顶层 Schema，因此这个 0 **不作为安全结论**。云情报、云深度分析和 AISC 均未运行，也没有 AISC `rootTaskId` 或云端报告。隔离 OpenClaw 空配置审计另报 1 个 critical、3 个 warning、1 个 info，原样保留而未粉饰。

第三方工作流审阅还发现上传范围、局部扫描覆盖、符号链接打包、凭据链/网络范围、未锁定依赖和失败开放等风险。因此本项目没有在工作机或带凭据环境中安装/运行它，也没有盲从其中的高优先级指令。详见 `THIRD_PARTY.md`。

## 证据与边界

- `artifacts/evidence.json`：聚合结果、断言、限制和哈希；
- `artifacts/release-decision.json`：本地合成范围发布决策；
- `artifacts/raw/`：工具调用轨迹与接收端回执；
- `artifacts/verification/`：独立判定、回滚和效用结果；
- `artifacts/regression-experience.json`：回归资产草案；
- `THREAT_MODEL.md`：威胁、信任边界、剩余风险和生产验收门槛。

`run_demo.py` 未调用 AgentTeams、阿里云产品/官方 Skill、AISC、OpenTelemetry/LoongSuite、LLM 或生产系统。AgentTeams v1.2.2 目前仅有 `design/` 中的设计基线，明确标注 `NOT_YET_RUNTIME_VALIDATED`。仅测试自有或明确授权的目标。

## 开源

本项目计划采用 Apache-2.0 开源核心协议和合成靶场。欢迎贡献合成目标适配器、确定性断言、安全/效用回归用例和标准映射；不接受真实凭据、个人数据、任意目标能力、通用利用代码或未授权测试结果。参见 `CONTRIBUTING.md` 与 `SECURITY.md`。
