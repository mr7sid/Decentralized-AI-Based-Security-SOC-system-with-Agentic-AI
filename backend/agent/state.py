from typing import TypedDict, NotRequired, Any

class InvestigationState(TypedDict):
    investigation_id: str
    incident_id: int
    asset_id: str
    fingerprint: str
    completed: list[str]
    automatic: NotRequired[bool]
    incident: NotRequired[dict[str,Any]]
    evidence: NotRequired[list[dict[str,Any]]]
    history: NotRequired[list[dict[str,Any]]]
    prior: NotRequired[dict[str,Any]]
    limitations: NotRequired[list[str]]
    analysis: NotRequired[dict[str,Any]]
    policy: NotRequired[dict[str,Any]]
    action: NotRequired[str]
    reasoning_provider: NotRequired[dict[str,Any]]
