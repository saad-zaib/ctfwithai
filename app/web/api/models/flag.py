# forge/web/api/models/flag.py
"""
Flag submission Pydantic models
"""
from typing import Optional
from pydantic import BaseModel, Field


class FlagSubmitRequest(BaseModel):
    machine_id:  str = Field(..., min_length=1, max_length=64)
    campaign_id: Optional[str] = Field(None, max_length=64)
    flag:        str = Field(..., min_length=1, max_length=256)
    user_id:     str = Field(..., min_length=1, max_length=64)