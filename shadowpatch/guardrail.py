"""确定性黑白名单安全护栏（Policy Gate，对应 docs/ARCHITECTURE.md §2.3.3 & docs/COMMAND_PLAYBOOK.md §3）。

核心职责：
在 AI 选好受控命令并填好路径/参数后，通过纯确定性代码检查：
1. 反命令注入检查：任何槽位严禁包含 `;`、`|`（除正则槽位受控枚举外）、`&`、`` ` ``、`$`、`>`、`<`、`..` 等危险字符。
2. 黑名单禁区（Blocklist —— 一票否决，有些地方绝对不可以碰）：
   - 操作系统核心与数据库目录禁区：`/`, `/etc`, `/bin`, `/usr`, `/root`, `/var/lib/mysql`, `/var/lib/postgresql` 等
   - 核心业务生命线路由禁区：`/api/auth/login`, `/api/v1/pay/callback`, `/healthz` 等
   - 内网保留网段与核心基础设施 VIP：`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` 及网关 VIP
   - 系统核心守护进程禁区：`PID <= 1000`
3. 白名单约束（Allowlist —— 必须在授权范围内）：
   - 命令 ID 必须在 `COMMAND_CATALOG` 内
   - 拼接的 `route_path` 必须以允许的业务前缀开头，且必须属于阶段一识别出的高危接口
   - 拼接的文件系统目录必须位于允许的应用沙箱目录前缀下
"""

from __future__ import annotations

import ipaddress
import posixpath
import re
from typing import Iterable

from .catalog import COMMAND_CATALOG
from .models import GuardrailCheckResult, SelectedCommandAction

# ============================================================================
# 1. 黑名单禁区（Blocklist —— 绝对不可触碰的红线）
# ============================================================================

# 绝对不可触碰的系统与数据库底层目录
FORBIDDEN_FS_PATHS: tuple[str, ...] = (
    "/",
    "/bin",
    "/sbin",
    "/usr",
    "/lib",
    "/lib64",
    "/boot",
    "/proc",
    "/sys",
    "/dev",
    "/etc",
    "/root",
    "/var/lib/mysql",
    "/var/lib/postgresql",
    "/var/lib/redis",
    "/var/lib/docker",
    "/var/lib/kubelet",
)

# 绝对不可阻断或降级的核心业务生命线路由
FORBIDDEN_BUSINESS_ROUTES: tuple[str, ...] = (
    "/api/auth/login",
    "/api/auth/token",
    "/sso/login",
    "/api/v1/order/create",
    "/api/v1/pay/callback",
    "/api/v1/checkout",
    "/healthz",
    "/readyz",
    "/livez",
    "/metrics",
)

# 绝对不可封禁的内网网段与核心网关 VIP
FORBIDDEN_IP_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("100.64.0.0/10"),  # CGNAT / 云内网组件网段
)

PROTECTED_INFRA_VIPS: frozenset[str] = frozenset(
    {
        "203.0.113.1",   # 公司出口网关 VIP
        "203.0.113.2",   # CDN 回源核心节点
        "8.8.8.8",       # 公共 DNS
    }
)

# 危险 Shell 注入字符（严禁出现在普通参数槽位中）
SHELL_META_RE = re.compile(r"[;&`$><\r\n\x00]")
# 正则过滤表达式槽位允许 `|`（或运算），但严禁出现命令替换与重定向
REGEX_SLOT_META_RE = re.compile(r"[;&`$><\r\n\x00]")


# ============================================================================
# 2. 白名单（Allowlist —— 只允许操作的安全范围）
# ============================================================================

ALLOWED_ROUTE_PREFIXES: tuple[str, ...] = (
    "/api/v1/billing/",
    "/api/v2/model/",
    "/api/v1/report/",
    "/api/v2/export/",
    "/plugin/",
)

ALLOWED_FS_DIR_PREFIXES: tuple[str, ...] = (
    "/var/lib/shadowpatch/dumps",
    "/etc/shadowpatch/rules.d",
    "/opt/app/data/uploads",
    "/opt/app/data/templates",
    "/var/www/uploads",
)

SAFE_CLASS_LIST_RE = re.compile(r"^[A-Za-z0-9_.,$]{3,240}$")
SAFE_REGEX_EXPR_RE = re.compile(r"^[A-Za-z0-9_.\-|()]{3,200}$")


def _normalize_posix_path(raw_path: str) -> str:
    """规范化路径并消除多余斜杠。"""
    cleaned = raw_path.strip().replace("\\", "/")
    if not cleaned.startswith("/"):
        return cleaned
    return posixpath.normpath(cleaned)


def validate_actions(
    actions: Iterable[SelectedCommandAction],
    authorized_high_risk_routes: Iterable[str],
    authorized_service_pids: Iterable[int],
) -> GuardrailCheckResult:
    """对 AI 拼接出的所有受控命令执行确定性白名单与黑名单校验。"""
    allowlist_hits: list[str] = []
    blocklist_violations: list[str] = []

    high_risk_route_set = set(authorized_high_risk_routes)
    service_pid_set = {str(pid) for pid in authorized_service_pids}

    action_list = list(actions)
    if not action_list:
        blocklist_violations.append("未提供任何待执行的受控命令动作")
        return GuardrailCheckResult(
            passed=False,
            allowlist_hits=allowlist_hits,
            blocklist_violations=blocklist_violations,
        )

    for idx, action in enumerate(action_list, start=1):
        prefix = f"[动作 {idx}: {action.command_id}]"

        # 1. 命令模板白名单检查
        if action.command_id not in COMMAND_CATALOG:
            blocklist_violations.append(f"{prefix} 命令 ID 不在预设《受控命令列表》白名单内")
            continue
        allowlist_hits.append(f"{prefix} 命令模板属于预设《受控命令列表》 ({action.command_name})")

        # 2. 逐个槽位做反注入与黑白名单检查
        for slot_name, raw_val in action.slot_values.items():
            val = str(raw_val).strip()

            # 2.1 Shell 元字符黑名单与路径穿越检查
            meta_re = REGEX_SLOT_META_RE if slot_name == "block_pattern" else SHELL_META_RE
            if meta_re.search(val):
                blocklist_violations.append(
                    f"{prefix} 槽位 '{slot_name}' 检出危险 Shell 元字符注入: {val!r}"
                )
                continue
            if ".." in val or "*" in val:
                blocklist_violations.append(
                    f"{prefix} 槽位 '{slot_name}' 检出禁止的路径穿越 '..' 或通配符 '*': {val!r}"
                )
                continue

            # 2.2 Web 路由路径黑白名单校验
            if slot_name == "route_path":
                norm_route = _normalize_posix_path(val)
                if any(
                    norm_route == forbidden or norm_route.startswith(forbidden + "/")
                    for forbidden in FORBIDDEN_BUSINESS_ROUTES
                ):
                    blocklist_violations.append(
                        f"{prefix} 触碰黑名单禁区：路由 '{norm_route}' 属于核心业务生命线接口，严禁阻断或篡改！"
                    )
                    continue
                if not any(norm_route.startswith(p) for p in ALLOWED_ROUTE_PREFIXES):
                    blocklist_violations.append(
                        f"{prefix} 未命中白名单：路由 '{norm_route}' 不在允许操作的业务 API 前缀范围内"
                    )
                    continue
                if high_risk_route_set and norm_route not in high_risk_route_set:
                    blocklist_violations.append(
                        f"{prefix} 越权操作：路由 '{norm_route}' 不属于阶段一认定的受影响高危接口 {sorted(high_risk_route_set)}"
                    )
                    continue
                allowlist_hits.append(
                    f"{prefix} 路由 '{norm_route}' 已通过白名单核验（属于阶段一锁定的高危接口，且未触碰核心交易/登录禁区）"
                )

            # 2.3 文件系统目录黑白名单校验
            elif slot_name in ("app_sub_dir", "dump_dir"):
                norm_dir = _normalize_posix_path(val)
                # 先检查是否允许的白名单子目录
                in_allowed = any(
                    norm_dir == allowed or norm_dir.startswith(allowed + "/")
                    for allowed in ALLOWED_FS_DIR_PREFIXES
                )
                if not in_allowed:
                    # 检查是否直接落入系统核心禁区
                    if any(
                        norm_dir == fb or norm_dir.startswith(fb + "/")
                        for fb in FORBIDDEN_FS_PATHS
                    ):
                        blocklist_violations.append(
                            f"{prefix} 触碰黑名单禁区：目录 '{norm_dir}' 属于操作系统/数据库核心禁区，严禁触碰！"
                        )
                    else:
                        blocklist_violations.append(
                            f"{prefix} 未命中白名单：目录 '{norm_dir}' 不在授权沙箱目录前缀内"
                        )
                    continue
                allowlist_hits.append(
                    f"{prefix} 目录路径 '{norm_dir}' 位于授权沙箱目录白名单内，未触碰系统禁区"
                )

            # 2.4 IP 地址黑白名单校验
            elif slot_name == "src_ip":
                if "/" in val:
                    blocklist_violations.append(
                        f"{prefix} 触碰黑名单禁区：严禁封禁 CIDR 网段 '{val}'，只允许封禁单个攻击源 IP"
                    )
                    continue
                try:
                    ip_obj = ipaddress.ip_address(val)
                except ValueError:
                    blocklist_violations.append(f"{prefix} 槽位 'src_ip' 不是合法的 IP 地址: {val!r}")
                    continue

                if isinstance(ip_obj, ipaddress.IPv4Address):
                    if any(ip_obj in net for net in FORBIDDEN_IP_NETWORKS):
                        blocklist_violations.append(
                            f"{prefix} 触碰黑名单禁区：IP '{val}' 属于内网/回环保留网段，严禁封禁！"
                        )
                        continue
                if val in PROTECTED_INFRA_VIPS:
                    blocklist_violations.append(
                        f"{prefix} 触碰黑名单禁区：IP '{val}' 属于受保护网关/基础设施 VIP，严禁封禁！"
                    )
                    continue
                allowlist_hits.append(
                    f"{prefix} 目标 IP '{val}' 已确认为外部独立公网地址，未触碰内网与 VIP 黑名单禁区"
                )

            # 2.5 进程 PID 黑白名单校验
            elif slot_name in ("service_pid", "malicious_child_pid"):
                if not val.isdigit():
                    blocklist_violations.append(f"{prefix} 槽位 '{slot_name}' 必须是正整数 PID: {val!r}")
                    continue
                pid_num = int(val)
                if pid_num <= 1000:
                    blocklist_violations.append(
                        f"{prefix} 触碰黑名单禁区：PID {pid_num} <= 1000，属于系统核心守护进程禁区，严禁操作！"
                    )
                    continue
                if slot_name == "service_pid" and service_pid_set and val not in service_pid_set:
                    blocklist_violations.append(
                        f"{prefix} 未命中白名单：服务进程 PID {val} 不在登记的受保护服务进程清单 {sorted(service_pid_set)} 中"
                    )
                    continue
                allowlist_hits.append(f"{prefix} 进程槽位 '{slot_name}={pid_num}' 通过系统进程禁区与归属校验")

            # 2.6 类名黑名单槽位与网关过滤表达式校验
            elif slot_name == "class_blacklist":
                if not SAFE_CLASS_LIST_RE.match(val):
                    blocklist_violations.append(
                        f"{prefix} 槽位 'class_blacklist' 格式不合法: {val!r}"
                    )
                    continue
                allowlist_hits.append(f"{prefix} 内存拦截类名列表 '{val}' 格式合法")

            elif slot_name == "block_pattern":
                if not SAFE_REGEX_EXPR_RE.match(val):
                    blocklist_violations.append(
                        f"{prefix} 槽位 'block_pattern' 包含非法字符: {val!r}"
                    )
                    continue
                allowlist_hits.append(f"{prefix} 网关过滤模式 '{val}' 格式合法")

    passed = len(blocklist_violations) == 0
    return GuardrailCheckResult(
        passed=passed,
        allowlist_hits=allowlist_hits,
        blocklist_violations=blocklist_violations,
    )
