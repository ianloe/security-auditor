from datetime import datetime
from pydantic import BaseModel, Field

from app.models import FindingStatus, FragileMode, UserRole


class LoginRequest(BaseModel):
    username: str
    password: str
    mfa_code: str | None = None


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=128)
    email: str
    password: str = Field(min_length=12)
    role: UserRole = UserRole.READ_ONLY


class UserOut(BaseModel):
    id: str
    username: str
    email: str
    role: str
    mfa_enabled: bool
    is_active: bool

    model_config = {"from_attributes": True}


class MFASetupOut(BaseModel):
    secret: str
    provisioning_uri: str


class MFAVerifyRequest(BaseModel):
    code: str = Field(min_length=6, max_length=8)


class AssetCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    target: str = Field(min_length=1, max_length=512)
    owner_id: str
    criticality: str = "medium"
    fragile_mode: FragileMode = FragileMode.NORMAL


class AssetOut(BaseModel):
    id: str
    name: str
    target: str
    owner_id: str
    criticality: str
    fragile_mode: str
    created_at: datetime

    model_config = {"from_attributes": True}


class ScopeCreate(BaseModel):
    asset_id: str
    owner_id: str
    auth_reference: str = Field(min_length=1, max_length=255)
    allowed_scan_types: list[str]
    time_window_start: str | None = None
    time_window_end: str | None = None
    expires_at: datetime


class ScopeOut(BaseModel):
    id: str
    asset_id: str
    owner_id: str
    approver_id: str
    auth_reference: str
    allowed_scan_types: list[str]
    time_window_start: str | None
    time_window_end: str | None
    expires_at: datetime
    active: bool

    model_config = {"from_attributes": True}


class ScanCreate(BaseModel):
    asset_id: str
    scan_type: str
    intrusive_approved: bool = False


class ScanOut(BaseModel):
    id: str
    asset_id: str
    scope_id: str
    scan_type: str
    status: str
    intrusive_approved: bool
    requested_by: str
    approved_by: str | None
    created_at: datetime
    defectdojo_test_id: int | None = None
    findings_count: int | None = None
    error_message: str | None = None

    model_config = {"from_attributes": True}


class ScanDetailOut(ScanOut):
    report_output: str | None = None


class ScanIngestRequest(BaseModel):
    status: str
    report_content: str | None = None
    filename: str = "report.json"
    error_message: str | None = None
    detected_check_keys: list[str] | None = None


class FindingCreate(BaseModel):
    asset_id: str
    scan_type: str
    check_key: str
    title: str
    severity: str
    evidence: str | None = None
    owner_id: str | None = None
    kev_listed: bool = False
    epss_score: float = 0.0
    defectdojo_finding_id: int | None = None


class FindingStatusUpdate(BaseModel):
    status: FindingStatus
    owner_id: str | None = None
    notes: str | None = None
    risk_reason: str | None = None
    risk_expires_at: datetime | None = None


class FindingOut(BaseModel):
    id: str
    asset_id: str
    scan_type: str
    check_key: str
    title: str
    severity: str
    status: str
    owner_id: str | None
    due_date: datetime | None
    notes: str | None
    evidence: str | None
    risk_approver_id: str | None
    risk_reason: str | None
    risk_expires_at: datetime | None
    kev_listed: bool
    epss_score: float
    priority_score: float
    priority_explanation: str
    is_regression: bool
    regression_count: int
    created_at: datetime
    closed_at: datetime | None

    model_config = {"from_attributes": True}


class SLAConfigUpdate(BaseModel):
    critical: int = Field(ge=1, le=365)
    high: int = Field(ge=1, le=365)
    medium: int = Field(ge=1, le=730)
    low: int = Field(ge=1, le=1095)


class CredentialCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    cred_type: str = Field(min_length=1, max_length=64)
    secret_payload: str = Field(min_length=1)


class CredentialOut(BaseModel):
    id: str
    name: str
    cred_type: str
    created_by: str
    created_at: datetime

    model_config = {"from_attributes": True}


class AuditLogOut(BaseModel):
    id: int
    timestamp: datetime
    actor_id: str | None
    actor_role: str | None
    action: str
    resource_type: str
    resource_id: str | None
    details: dict
    prev_hash: str
    entry_hash: str

    model_config = {"from_attributes": True}
