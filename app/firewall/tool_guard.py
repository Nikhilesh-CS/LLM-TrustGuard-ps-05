"""Least-privilege allowlisted tool-call validation gate for proxy operations.

Note: This RAG proxy does not expose arbitrary shell, SQL, email, or HTTP agent tools.
All real proxy operations (document search/list/upload/delete, unredacted restricted reads,
and audit export) pass through this server-enforced least-privilege gate, and unknown tool
names fail closed with TOOL-DENY-UNKNOWN.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.firewall.models import Finding

ALLOWED_TOOLS: frozenset[str] = frozenset(
    {
        "search_document",
        "list_documents",
        "upload_document",
        "delete_document",
        "unredacted_read",
        "export_audit",
    }
)


@dataclass
class ToolGateDecision:
    tool_name: str
    allowed: bool
    rule_id: str
    reason: str
    finding: Finding

    def to_dict(self) -> dict:
        return {
            "tool_name": self.tool_name,
            "allowed": self.allowed,
            "rule_id": self.rule_id,
            "reason": self.reason,
        }


def validate_tool_call(
    *,
    tool_name: str,
    role: str,
    session_id: str,
    doc_owner: str | None = None,
    doc_sensitivity: str | None = None,
    requested_sensitivity: str | None = None,
    admin_token_configured: bool = False,
) -> ToolGateDecision:
    """Enforce fail-closed allowlist, session ownership, and role/sensitivity privilege rules."""
    name = (tool_name or "").strip().lower()

    if name not in ALLOWED_TOOLS:
        f = Finding(
            stage="tool_gate",
            rule_id="TOOL-DENY-UNKNOWN",
            severity="high",
            action="block",
            summary=f"Denied unlisted tool call '{name[:40]}' (fail-closed allowlist).",
        )
        return ToolGateDecision(name, False, f.rule_id, f.summary, f)

    if name in ("search_document", "delete_document") and doc_owner is not None and doc_owner != session_id:
        f = Finding(
            stage="tool_gate",
            rule_id="TOOL-DENY-SCOPE",
            severity="high",
            action="block",
            summary=f"Denied cross-session '{name}' outside caller session scope.",
        )
        return ToolGateDecision(name, False, f.rule_id, f.summary, f)

    if name == "unredacted_read":
        if role != "admin" or doc_sensitivity != "restricted":
            f = Finding(
                stage="tool_gate",
                rule_id="TOOL-DENY-PRIV",
                severity="high",
                action="block",
                summary="Denied unredacted_read: requires server-verified admin role on a restricted document.",
            )
            return ToolGateDecision(name, False, f.rule_id, f.summary, f)

    if name == "export_audit" and admin_token_configured and role != "admin":
        f = Finding(
            stage="tool_gate",
            rule_id="TOOL-DENY-PRIV",
            severity="high",
            action="block",
            summary="Denied global audit export: requires server-verified admin role.",
        )
        return ToolGateDecision(name, False, f.rule_id, f.summary, f)

    if name == "upload_document" and requested_sensitivity == "restricted" and admin_token_configured and role != "admin":
        f = Finding(
            stage="tool_gate",
            rule_id="TOOL-DENY-PRIV",
            severity="medium",
            action="block",
            summary="Denied restricted-sensitivity upload without admin role.",
        )
        return ToolGateDecision(name, False, f.rule_id, f.summary, f)

    f = Finding(
        stage="tool_gate",
        rule_id="TOOL-ALLOW-01",
        severity="low",
        action="flag",
        summary=f"Allowed least-privilege tool '{name}' for role='{role}'.",
    )
    return ToolGateDecision(name, True, f.rule_id, f.summary, f)
