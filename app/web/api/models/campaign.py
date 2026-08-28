# forge/web/api/models/campaign.py
"""
Campaign-related Pydantic request/response models.
"""
from pydantic import BaseModel, Field
from typing import Optional, List


class CampaignCreateRequest(BaseModel):
    """Create a new campaign — used by both enterprise_staff and individual users."""
    campaign_name: str = Field(..., min_length=1, max_length=256)
    difficulty: int = Field(default=2, ge=1, le=5)
    machine_ids: List[str] = Field(..., min_length=1, description="IDs of machines to include")
    time_limit_minutes: int = Field(default=30, ge=5, le=480)


class CampaignAssignRequest(BaseModel):
    """Assign a campaign to users (teacher→students or friend→friends)."""
    user_ids: List[str] = Field(..., min_length=1, max_length=30)


class CampaignShareRequest(BaseModel):
    """Share a campaign with friends (individual users, max 5)."""
    user_ids: List[str] = Field(..., min_length=1, max_length=5)


class CampaignGradeRequest(BaseModel):
    """Submit or update a grade for a student."""
    student_id: str
    grade: Optional[str] = Field(None, max_length=16)   # A/B/C/D/F or Pass/Fail
    score: Optional[int] = Field(None, ge=0, le=100)     # numeric 0-100
    feedback: Optional[str] = Field(None, max_length=2000)


class CampaignBulkGradeRequest(BaseModel):
    """Bulk grade multiple students."""
    grades: List[CampaignGradeRequest]