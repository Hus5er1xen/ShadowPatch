"""人为预设的《受控命令列表（Command Catalog）》与槽位拼装引擎（对应 docs/COMMAND_PLAYBOOK.md §2）。

核心原则：
1. AI 绝不能自由发明命令或编写任意 Shell 脚本。
2. AI 只能通过 `command_id` 在本列表中寻找命令，并将路径、PID、IP、类名等填入预设的 `required_slots` 中。
3. 拼装器以安全的参数数组（`argv`）形式渲染命令，并同步渲染配套的一键回滚命令（`rollback_argv`）。
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass
from typing import Mapping

from .models import SelectedCommandAction


class CatalogError(ValueError):
    """命令模板不存在或槽位缺失。"""


@dataclass(frozen=True)
class CommandTemplate:
    """单条受控命令模板定义。"""

    command_id: str
    name: str
    category: str
    description: str
    required_slots: tuple[str, ...]
    argv_template: tuple[str, ...]
    rollback_argv_template: tuple[str, ...]


# ============================================================================
# 人为预设的《受控命令列表》（五大类代表性软补丁命令）
# ============================================================================

COMMAND_CATALOG: dict[str, CommandTemplate] = {
    "CMD-PROC-KILL-CHILD-01": CommandTemplate(
        command_id="CMD-PROC-KILL-CHILD-01",
        name="查杀由服务进程派生出的异常恶意子进程树",
        category="process_containment",
        description="当内存/eBPF 探针捕获到高危接口服务进程正在派生异常子进程（如反弹 Shell /bin/sh、bash、curl）时，转储取证后立即查杀该子进程。",
        required_slots=("service_pid", "malicious_child_pid", "expected_comm", "dump_dir"),
        argv_template=(
            "sp-proc-ctl",
            "kill-malicious-child",
            "--parent-pid",
            "{service_pid}",
            "--child-pid",
            "{malicious_child_pid}",
            "--verify-comm",
            "{expected_comm}",
            "--dump-dir",
            "{dump_dir}",
        ),
        rollback_argv_template=(
            "sp-proc-ctl",
            "inspect-dump",
            "--dump-dir",
            "{dump_dir}",
            "--child-pid",
            "{malicious_child_pid}",
        ),
    ),
    "CMD-RASP-DENY-CLASS-01": CommandTemplate(
        command_id="CMD-RASP-DENY-CLASS-01",
        name="运行时内存反序列化/反射危险类热拉黑",
        category="memory_rasp_hotpatch",
        description="向目标服务进程动态注入内存级 RASP 钩子，在指定高危路由上禁止加载或反序列化危险类（Gadget/命令执行类），无需重启服务。",
        required_slots=("service_pid", "class_blacklist", "route_path", "ttl", "cve_id"),
        argv_template=(
            "sp-rasp-ctl",
            "hook",
            "add-class-blacklist",
            "--pid",
            "{service_pid}",
            "--classes",
            "{class_blacklist}",
            "--scope-route",
            "{route_path}",
            "--action",
            "block",
            "--ttl",
            "{ttl}",
            "--tag",
            "{cve_id}",
        ),
        rollback_argv_template=(
            "sp-rasp-ctl",
            "hook",
            "remove",
            "--pid",
            "{service_pid}",
            "--scope-route",
            "{route_path}",
            "--tag",
            "{cve_id}",
        ),
    ),
    "CMD-GW-ROUTE-FILTER-01": CommandTemplate(
        command_id="CMD-GW-ROUTE-FILTER-01",
        name="网关层高危接口恶意特征热拦截",
        category="gateway_route_softpatch",
        description="在 API 网关层对指定高危路由与 HTTP 方法挂载针对性的载荷过滤表达式，阻断 1-Day 攻击请求进入后端。",
        required_slots=("route_path", "http_method", "block_pattern", "ttl", "cve_id"),
        argv_template=(
            "sp-gw-ctl",
            "rule",
            "add",
            "--route",
            "{route_path}",
            "--method",
            "{http_method}",
            "--block-expr",
            "{block_pattern}",
            "--ttl",
            "{ttl}",
            "--tag",
            "{cve_id}",
        ),
        rollback_argv_template=(
            "sp-gw-ctl",
            "rule",
            "del",
            "--route",
            "{route_path}",
            "--tag",
            "{cve_id}",
        ),
    ),
    "CMD-FW-BAN-IP-01": CommandTemplate(
        command_id="CMD-FW-BAN-IP-01",
        name="边界防火墙封禁活跃 1-Day 攻击源 IP",
        category="network_containment",
        description="在主机或边界防火墙黑名单中临时封禁正在发起 1-Day 漏洞利用的外部攻击源 IP。",
        required_slots=("src_ip", "ttl", "cve_id"),
        argv_template=(
            "sp-fw-ctl",
            "block-ip",
            "--src",
            "{src_ip}",
            "--ttl",
            "{ttl}",
            "--reason",
            "{cve_id}",
        ),
        rollback_argv_template=(
            "sp-fw-ctl",
            "unblock-ip",
            "--src",
            "{src_ip}",
        ),
    ),
    "CMD-FS-RO-REMOUNT-01": CommandTemplate(
        command_id="CMD-FS-RO-REMOUNT-01",
        name="高危应用子目录临时切换为只读且禁止执行 (ro,noexec)",
        category="filesystem_guard",
        description="针对任意文件上传或模板写入类 1-Day 漏洞，将受影响的业务子目录临时锁死为只读且不可执行。",
        required_slots=("app_sub_dir", "ttl", "cve_id"),
        argv_template=(
            "sp-fs-ctl",
            "lock-dir",
            "--target-dir",
            "{app_sub_dir}",
            "--mode",
            "ro,noexec",
            "--ttl",
            "{ttl}",
            "--tag",
            "{cve_id}",
        ),
        rollback_argv_template=(
            "sp-fs-ctl",
            "unlock-dir",
            "--target-dir",
            "{app_sub_dir}",
            "--tag",
            "{cve_id}",
        ),
    ),
}


def list_catalog() -> list[CommandTemplate]:
    """返回所有受控命令模板。"""
    return list(COMMAND_CATALOG.values())


def _format_cmd_preview(argv: list[str]) -> str:
    """将参数数组格式化为可读命令字符串（仅供 SOC 审阅展示，执行时直接走 argv）。"""
    return " ".join(shlex.quote(part) for part in argv)


def assemble_command(command_id: str, slot_values: Mapping[str, str]) -> SelectedCommandAction:
    """按命令 ID 从受控列表中寻址，并将槽位参数填入模板。"""
    if command_id not in COMMAND_CATALOG:
        raise CatalogError(
            f"非法命令 ID '{command_id}'：不在预设的《受控命令列表》中（严禁 AI 发明列表外命令）"
        )

    template = COMMAND_CATALOG[command_id]
    clean_slots: dict[str, str] = {str(k): str(v) for k, v in slot_values.items()}

    missing = [slot for slot in template.required_slots if not clean_slots.get(slot)]
    if missing:
        raise CatalogError(f"命令 '{command_id}' 缺少必填槽位参数: {', '.join(missing)}")

    extra = [slot for slot in clean_slots if slot not in template.required_slots]
    if extra:
        raise CatalogError(f"命令 '{command_id}' 存在未定义的额外槽位参数: {', '.join(extra)}")

    rendered_argv = [token.format(**clean_slots) for token in template.argv_template]
    rollback_argv = [token.format(**clean_slots) for token in template.rollback_argv_template]

    return SelectedCommandAction(
        command_id=template.command_id,
        command_name=template.name,
        slot_values=clean_slots,
        rendered_argv=rendered_argv,
        rendered_command=_format_cmd_preview(rendered_argv),
        rollback_argv=rollback_argv,
        rollback_command=_format_cmd_preview(rollback_argv),
    )
