"""核心数据结构与契约模型（对应 docs/ARCHITECTURE.md §3）。

贯穿三大阶段的数据对象：
1. 阶段一：OfficialCVEInput -> VulnAssessmentReport（漏洞原理理解、内部是否存在漏洞、修复方案、高危接口监控画像）
2. 阶段二：TelemetryEvent -> ExploitVerdict（高危接口 HTTP 请求上下文 + 内存/进程状况联合研判）
3. 阶段三：CommandProposal -> GuardrailResult -> SOCApprovalReceipt -> ExecutionRecord（受控命令拼接、黑白名单校验、SOC 理由审批与归档）
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


# ============================================================================
# 阶段一：官方 CVE 输入与漏洞理解自查模型
# ============================================================================


@dataclass
class OfficialCVEInput:
    """官方输入的最新 CVE 漏洞情报。"""

    cve_id: str
    title: str
    affected_component: str
    vulnerable_version_range: str
    fixed_version: str
    cwe: str
    advisory_summary: str
    patch_diff: str
    dangerous_sink: str


@dataclass
class HighRiskInterface:
    """内部自查发现的存在漏洞的高危接口。"""

    service_name: str
    service_pid: int
    route: str
    method: str
    code_location: str
    sink_call: str
    exposure: str = "internet-facing"


@dataclass
class VulnAssessmentReport:
    """阶段一产物：AI 漏洞理解、内部存在性判定与双轨修复方案。"""

    assessment_id: str
    cve_id: str
    evaluated_at: str
    # 1. 漏洞原理理解
    root_cause: str
    trigger_mechanism: str
    expected_runtime_anomalies: list[str]
    # 2. 是否存在漏洞
    is_vulnerable: bool
    confidence: float
    installed_version: str
    high_risk_interfaces: list[HighRiskInterface]
    # 3. 正式修复方案（给研发）与 48h 临时监控画像（给阶段二探针）
    official_fix_plan: str
    watch_routes: list[str]
    memory_watch_hooks: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# ============================================================================
# 阶段二：高危接口请求上下文 + 内存状况遥测与研判模型
# ============================================================================


@dataclass
class HttpRequestContext:
    """命中高危接口的 HTTP 请求上下文。"""

    trace_id: str
    client_ip: str
    method: str
    path: str
    headers: dict[str, str]
    raw_body: str
    normalized_payload: str


@dataclass
class MemoryRuntimeTelemetry:
    """同一请求处理期间捕获的内存与进程状况（eBPF / RASP 遥测）。"""

    host: str
    service_name: str
    service_pid: int
    # 异常子进程调用（如 Web 进程派生 /bin/sh, bash, curl 等）
    abnormal_subprocess_detected: bool = False
    child_pid: int | None = None
    child_comm: str = ""
    child_cmdline: str = ""
    kernel_action: str = "NONE"
    # 反序列化与危险反射调用栈
    deserialization_anomaly_detected: bool = False
    dangerous_classes: list[str] = field(default_factory=list)
    call_stack: list[str] = field(default_factory=list)
    # 内存页异常（如 RWX 内存分配、动态字节码加载、敏感文件读取）
    rwx_memory_page_detected: bool = False
    sensitive_file_accessed: str = ""


@dataclass
class TelemetrySnapshot:
    """高危接口“流量上下文 + 内存状况”联合快照。"""

    snapshot_id: str
    cve_id: str
    captured_at: str
    http_context: HttpRequestContext
    memory_telemetry: MemoryRuntimeTelemetry

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ExploitVerdict:
    """阶段二产物：AI 对是否存在漏洞利用的研判结果。"""

    snapshot_id: str
    cve_id: str
    is_exploit: bool
    confidence: float
    attack_type: str
    traffic_evidence: str
    memory_evidence: str
    reasoning: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# ============================================================================
# 阶段三：受控命令列表拼装、黑白名单校验、SOC 审批与归档模型
# ============================================================================


@dataclass
class SelectedCommandAction:
    """AI 从受控命令列表中选出并填充槽位后的单条命令动作。"""

    command_id: str
    command_name: str
    slot_values: dict[str, str]
    rendered_argv: list[str] = field(default_factory=list)
    rendered_command: str = ""
    rollback_argv: list[str] = field(default_factory=list)
    rollback_command: str = ""


@dataclass
class GuardrailCheckResult:
    """确定性白名单与黑名单校验结果。"""

    passed: bool
    allowlist_hits: list[str] = field(default_factory=list)
    blocklist_violations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ActionProposal:
    """AI 提交给 SOC 同事审批的完整软补丁方案与理由卡片。"""

    incident_id: str
    cve_id: str
    snapshot_id: str
    proposed_at: str
    actions: list[SelectedCommandAction]
    # AI 写给 SOC 同事的详细理由
    why_execute: str
    business_impact: str
    risk_if_ignored: str
    ttl_hours: int
    guardrail_result: GuardrailCheckResult
    proposal_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SOCApprovalReceipt:
    """SOC 同事的审批决定回执。"""

    incident_id: str
    proposal_sha256: str
    decision: str  # "APPROVED" | "REJECTED"
    reviewer: str
    reviewed_at: str
    comment: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CommandExecutionReceipt:
    """受控命令实际执行结果记录。"""

    command_id: str
    executed_argv: list[str]
    executed_command: str
    rollback_command: str
    exit_code: int
    stdout: str
    executed_at: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
