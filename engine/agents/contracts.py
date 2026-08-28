from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class ResearchReport:
    findings: list[str] = field(default_factory=list)
    compatibility_notes: list[str] = field(default_factory=list)
    exploit_feasibility: str = ""
    raw_summary: str = ""
    research_json: dict[str, Any] = field(default_factory=dict)


@dataclass
class BuildPlan:
    files: list[dict[str, Any]] = field(default_factory=list)
    vulnerability: dict[str, Any] = field(default_factory=dict)
    exploit_chain: list[str] = field(default_factory=list)
    docker: dict[str, Any] = field(default_factory=dict)
    dependencies: list[dict[str, Any]] = field(default_factory=list)
    notes: str = ""
    scaffold_framework: str = ""
    framework_version: str = ""


@dataclass
class CriticReview:
    passed: bool = False
    issues: list[str] = field(default_factory=list)
    deterministic_issues: list[str] = field(default_factory=list)
    deterministic_warnings: list[str] = field(default_factory=list)
    llm_issues: list[str] = field(default_factory=list)
    # Parallel list to llm_issues: each entry is the blocker_type the LLM assigned.
    # Values: "vuln_missing" | "flag_unreachable" | "other"
    llm_blocker_types: list[str] = field(default_factory=list)
    llm_recommendations: list[str] = field(default_factory=list)
    summary: str = ""


@dataclass
class DeployResult:
    success: bool = False
    service_url: str = ""
    details: str = ""
    error: str = ""


@dataclass
class ValidationResult:
    passed: bool = False
    found_flag: bool = False
    status: str = "failed"
    details: str = ""
    fix_report: str = ""
