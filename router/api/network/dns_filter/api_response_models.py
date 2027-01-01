from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from .api_envelopes import SuccessEnvelope
from .models import (
    CategorySource,
    ConditionalActivation,
    ConditionalRule,
    CustomDomain,
    CustomDomainList,
    CustomListAssignment,
    DeviceDNSOverride,
    DNSFilterSettings,
    DNSFilterStatistics,
    DNSListSource,
    DomainFilterPolicy,
    DomainLookupResult,
    EffectivePolicy,
    PolicyAssignment,
    PolicyStatistics,
    ZoneDNSAssignment,
)

class DNSSourceListResponse(SuccessEnvelope):

    sources: list[DNSListSource]
    total: int
    page: int
    per_page: int
    pages: int


class DNSSourceResponse(SuccessEnvelope):

    message: str | None = None
    source: DNSListSource


class RefreshSourceResponse(SuccessEnvelope):

    success: bool
    message: str
    error_code: str | None = None


class CustomDomainListResponse(SuccessEnvelope):

    domains: list[CustomDomain]
    total: int
    page: int
    per_page: int
    pages: int


class CustomDomainResponse(SuccessEnvelope):

    message: str
    domain: CustomDomain


class BulkAddResponse(SuccessEnvelope):

    message: str
    added: int
    errors: int
    rejected: list[str] = []


class DomainListListResponse(SuccessEnvelope):

    lists: list[CustomDomainList]
    total: int
    page: int
    per_page: int
    pages: int


class DomainListResponse(SuccessEnvelope):

    message: str | None = None
    list: CustomDomainList = Field(..., alias="list")

    model_config = {"populate_by_name": True}


class ListAssignmentListResponse(SuccessEnvelope):

    assignments: list[CustomListAssignment]
    total: int


class ListAssignmentResponse(SuccessEnvelope):

    message: str
    assignment: CustomListAssignment


class ZoneListAssignmentsResponse(SuccessEnvelope):

    zone_id: str
    assignments: list[dict[str, Any]]
    total: int


class DeviceListAssignmentsResponse(SuccessEnvelope):

    device_uuid: str
    assignments: list[dict[str, Any]]
    total: int


class UserListAssignmentsResponse(SuccessEnvelope):

    username: str
    assignments: list[dict[str, Any]]
    total: int


class RoleListAssignmentsResponse(SuccessEnvelope):

    role: str
    assignments: list[dict[str, Any]]
    total: int


class ZoneDNSConfigResponse(SuccessEnvelope):

    zone_id: str
    message: str | None = None
    config: ZoneDNSAssignment


class ApplyResponse(SuccessEnvelope):

    message: str


class DeviceOverrideListResponse(SuccessEnvelope):

    overrides: list[DeviceDNSOverride]
    total: int


class DeviceOverrideResponse(SuccessEnvelope):

    exists: bool | None = None
    message: str | None = None
    override: DeviceDNSOverride | None = None


class BlockDomainResponse(SuccessEnvelope):

    message: str
    domain: str
    already_blocked: bool = False
    override: DeviceDNSOverride


class LookupResponse(SuccessEnvelope):

    result: DomainLookupResult


class StatisticsResponse(SuccessEnvelope):

    statistics: DNSFilterStatistics


class SettingsResponse(SuccessEnvelope):

    settings: DNSFilterSettings


class SettingsUpdateResponse(SuccessEnvelope):

    message: str
    settings: DNSFilterSettings


class ContentBlockingListEntry(BaseModel):

    id: str
    kind: str
    license: str
    url: str
    downloaded: bool
    size: int = 0
    updated_at: str = ""


class ContentBlockingCatalogResponse(SuccessEnvelope):

    lists: list[ContentBlockingListEntry] = Field(default_factory=list)


class SchedulerJobsResponse(SuccessEnvelope):

    jobs: list[dict[str, Any]]
    total: int


class SyncSchedulerResponse(SuccessEnvelope):

    message: str
    job_count: int


class CategorySourceListResponse(SuccessEnvelope):

    message: str = Field(default="Success")
    sources: list[CategorySource]
    total: int


class CategorySourceResponse(SuccessEnvelope):

    message: str = Field(default="Success")
    source: CategorySource


class CategoryRefreshResponse(SuccessEnvelope):

    success: bool
    message: str


class CategoryListResponse(SuccessEnvelope):

    message: str = Field(default="Success")
    categories: list[dict[str, Any]]
    total_domains: int
    total_sources: int


class CategoryDetailResponse(SuccessEnvelope):

    message: str = Field(default="Success")
    category: str
    domain_count: int
    sources: list[CategorySource]
    sample_domains: list[str]


class CategoryRefreshAllResponse(SuccessEnvelope):

    message: str = Field(default="Success")
    category: str
    results: list[dict[str, Any]]


class PolicyListResponse(SuccessEnvelope):

    message: str = Field(default="Success")
    policies: list[DomainFilterPolicy]
    total: int


class PolicyTemplateListResponse(SuccessEnvelope):

    message: str = Field(default="Success")
    templates: list[DomainFilterPolicy]
    total: int


class PolicyResponse(SuccessEnvelope):

    message: str = Field(default="Success")
    policy: DomainFilterPolicy


class PolicyAssignmentListResponse(SuccessEnvelope):

    message: str = Field(default="Success")
    assignments: list[PolicyAssignment]
    total: int


class PolicyAssignmentResponse(SuccessEnvelope):

    message: str = Field(default="Success")
    assignment: PolicyAssignment


class EffectivePolicyResponse(SuccessEnvelope):

    message: str = Field(default="Success")
    effective_policy: EffectivePolicy


class EnhancedLookupResponse(SuccessEnvelope):

    message: str = Field(default="Success")
    result: dict[str, Any]


class CategoryStatisticsResponse(SuccessEnvelope):

    message: str = Field(default="Success")
    statistics: dict[str, Any]


class PolicyStatisticsResponse(SuccessEnvelope):

    message: str = Field(default="Success")
    statistics: PolicyStatistics


class KidsPresetResponse(SuccessEnvelope):

    message: str = Field(default="Success")
    policy: DomainFilterPolicy
    missing_recommendations: list[str] = Field(
        default_factory=list,
        description=(
            "Actionable hints for operator: e.g. 'NRD source not configured', "
            "'SafeSearch not enabled for this zone'. Empty when fully wired."
        ),
    )


class ConditionalRuleListResponse(SuccessEnvelope):

    rules: list[ConditionalRule]
    total: int


class ConditionalRuleResponse(SuccessEnvelope):

    message: str | None = None
    rule: ConditionalRule


class ConditionalPresetsResponse(SuccessEnvelope):

    presets: list[dict[str, Any]]


class ActivationListResponse(SuccessEnvelope):

    activations: list[ConditionalActivation]
    total: int


class ActivationResponse(SuccessEnvelope):

    message: str
    activation: ConditionalActivation


class DeactivateResponse(SuccessEnvelope):

    message: str
    activation_id: str


class ActivationLogResponse(SuccessEnvelope):

    log: list[dict[str, Any]]
    total: int
    limit: int
    offset: int


class ConditionalStatisticsResponse(SuccessEnvelope):

    statistics: dict[str, Any]
    health: dict[str, Any]


class ConditionalHealthResponse(SuccessEnvelope):

    model_config = {"extra": "allow"}


class ConditionalHealthFixResponse(SuccessEnvelope):

    fixed: bool
    health: dict[str, Any]
    message: str


class TestTriggerResponse(SuccessEnvelope):

    domain: str
    source_ip: str
    new_activations: list[dict[str, Any]]
    activations_extended: bool
    message: str


class EchObservationListResponse(SuccessEnvelope):

    observations: list[dict[str, Any]]
    stats: dict[str, int]


class C2SuspectListResponse(SuccessEnvelope):

    suspects: list[dict[str, Any]]
    enabled: bool
    stats: dict[str, Any]


__all__ = [
    "DNSSourceListResponse",
    "DNSSourceResponse",
    "RefreshSourceResponse",
    "CustomDomainListResponse",
    "CustomDomainResponse",
    "BulkAddResponse",
    "DomainListListResponse",
    "DomainListResponse",
    "ListAssignmentListResponse",
    "ListAssignmentResponse",
    "ZoneListAssignmentsResponse",
    "DeviceListAssignmentsResponse",
    "UserListAssignmentsResponse",
    "ZoneDNSConfigResponse",
    "ApplyResponse",
    "DeviceOverrideListResponse",
    "DeviceOverrideResponse",
    "BlockDomainResponse",
    "LookupResponse",
    "StatisticsResponse",
    "SettingsResponse",
    "SettingsUpdateResponse",
    "SchedulerJobsResponse",
    "SyncSchedulerResponse",
    "CategorySourceListResponse",
    "CategorySourceResponse",
    "CategoryRefreshResponse",
    "CategoryListResponse",
    "CategoryDetailResponse",
    "CategoryRefreshAllResponse",
    "PolicyListResponse",
    "PolicyTemplateListResponse",
    "PolicyResponse",
    "PolicyAssignmentListResponse",
    "PolicyAssignmentResponse",
    "EffectivePolicyResponse",
    "EnhancedLookupResponse",
    "CategoryStatisticsResponse",
    "PolicyStatisticsResponse",
    "KidsPresetResponse",
    "ConditionalRuleListResponse",
    "ConditionalRuleResponse",
    "ConditionalPresetsResponse",
    "ActivationListResponse",
    "ActivationResponse",
    "DeactivateResponse",
    "ActivationLogResponse",
    "ConditionalStatisticsResponse",
    "ConditionalHealthResponse",
    "ConditionalHealthFixResponse",
    "TestTriggerResponse",
    "EchObservationListResponse",
    "C2SuspectListResponse",
]
