from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Optional

from agents.contracts import BuildPlan, CriticReview, DeployResult, ResearchReport, ValidationResult
from config import VALIDATION_MAX_ATTEMPTS


@dataclass
class PipelineState:
    spec: dict[str, Any]
    workspace_dir: str
    service_url: str
    research_report: Optional[ResearchReport] = None
    build_plan: Optional[BuildPlan] = None
    written_files: list[str] = field(default_factory=list)
    critic_review: Optional[CriticReview] = None
    deploy_result: Optional[DeployResult] = None
    validation_result: Optional[ValidationResult] = None
    current_node: str = "researcher"
    retry_count: int = 0
    max_retries: int = 3
    route_history: list[str] = field(default_factory=list)
    error_history: list[str] = field(default_factory=list)
    pending_feedback: list[str] = field(default_factory=list)
    final_status: str = "running"
    validation_attempts_used: int = 0
    validation_max_attempts: int = VALIDATION_MAX_ATTEMPTS

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        if self.research_report:
            data["research_report"] = asdict(self.research_report)
        if self.build_plan:
            data["build_plan"] = asdict(self.build_plan)
        if self.critic_review:
            data["critic_review"] = asdict(self.critic_review)
        if self.deploy_result:
            data["deploy_result"] = asdict(self.deploy_result)
        if self.validation_result:
            data["validation_result"] = asdict(self.validation_result)
        return data
