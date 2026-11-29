from typing import Optional
from pydantic import BaseModel, Field


class GitHubScanRequest(BaseModel):
    repository_url: str = Field(min_length=15, max_length=300)
    include_git_history: bool = False
    git_commit_limit: int = Field(default=10, ge=1, le=25)
    check_dependencies: bool = True


class LocalScanRequest(BaseModel):
    folder_path: str = Field(min_length=2, max_length=500)
    include_git_history: bool = False
    git_commit_limit: int = Field(default=10, ge=1, le=25)
    check_dependencies: bool = True


class FindingStatusUpdate(BaseModel):
    status: str = Field(pattern="^(open|false_positive|resolved)$")


class SettingUpdateRequest(BaseModel):
    setting_name: str = Field(min_length=2, max_length=100)
    setting_value: str = Field(max_length=500)
