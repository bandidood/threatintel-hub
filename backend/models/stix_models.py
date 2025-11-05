"""
STIX 2.1 Pydantic Models for ThreatIntel Hub
"""
from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
from datetime import datetime
from enum import Enum


class IndicatorType(str, Enum):
    """Indicator types"""
    IPV4 = "ipv4-addr"
    IPV6 = "ipv6-addr"
    DOMAIN = "domain-name"
    URL = "url"
    EMAIL = "email-addr"
    FILE_HASH_MD5 = "file:hashes.MD5"
    FILE_HASH_SHA1 = "file:hashes.'SHA-1'"
    FILE_HASH_SHA256 = "file:hashes.'SHA-256'"
    MUTEX = "mutex"
    REGISTRY_KEY = "windows-registry-key"


class ThreatLevel(str, Enum):
    """Threat level classifications"""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class IndicatorModel(BaseModel):
    """Indicator of Compromise (IoC) model"""
    id: str = Field(..., description="Unique identifier")
    type: IndicatorType
    value: str = Field(..., description="Actual indicator value (IP, hash, domain, etc.)")
    pattern: Optional[str] = Field(None, description="STIX pattern")
    confidence: int = Field(ge=0, le=100, description="Confidence level 0-100")
    threat_level: ThreatLevel
    first_seen: datetime
    last_seen: datetime
    valid_from: datetime
    valid_until: Optional[datetime] = None
    tags: List[str] = Field(default_factory=list)
    source: str = Field(..., description="Intelligence source")
    description: Optional[str] = None
    kill_chain_phases: List[str] = Field(default_factory=list)
    labels: List[str] = Field(default_factory=list)
    external_references: List[Dict[str, Any]] = Field(default_factory=list)
    
    class Config:
        use_enum_values = True


class ThreatActorModel(BaseModel):
    """Threat Actor entity model"""
    id: str
    name: str
    aliases: List[str] = Field(default_factory=list)
    description: Optional[str] = None
    threat_level: ThreatLevel
    sophistication: Optional[str] = None
    resource_level: Optional[str] = None
    primary_motivation: Optional[str] = None
    secondary_motivations: List[str] = Field(default_factory=list)
    country: Optional[str] = None
    first_seen: datetime
    last_seen: datetime
    goals: List[str] = Field(default_factory=list)
    labels: List[str] = Field(default_factory=list)
    external_references: List[Dict[str, Any]] = Field(default_factory=list)


class AttackPatternModel(BaseModel):
    """MITRE ATT&CK Pattern model"""
    id: str
    mitre_id: str = Field(..., description="MITRE ATT&CK ID (e.g., T1566)")
    name: str
    description: str
    tactics: List[str] = Field(default_factory=list)
    techniques: List[str] = Field(default_factory=list)
    sub_techniques: List[str] = Field(default_factory=list)
    kill_chain_phases: List[str] = Field(default_factory=list)
    platforms: List[str] = Field(default_factory=list)
    data_sources: List[str] = Field(default_factory=list)
    detection: Optional[str] = None
    mitigation: Optional[str] = None
    external_references: List[Dict[str, Any]] = Field(default_factory=list)


class MalwareModel(BaseModel):
    """Malware entity model"""
    id: str
    name: str
    aliases: List[str] = Field(default_factory=list)
    description: Optional[str] = None
    malware_types: List[str] = Field(default_factory=list)
    is_family: bool = False
    first_seen: datetime
    last_seen: datetime
    kill_chain_phases: List[str] = Field(default_factory=list)
    labels: List[str] = Field(default_factory=list)
    capabilities: List[str] = Field(default_factory=list)


class CampaignModel(BaseModel):
    """Campaign entity model"""
    id: str
    name: str
    description: Optional[str] = None
    first_seen: datetime
    last_seen: datetime
    objective: Optional[str] = None
    aliases: List[str] = Field(default_factory=list)
    labels: List[str] = Field(default_factory=list)


class VulnerabilityModel(BaseModel):
    """Vulnerability model (CVE)"""
    id: str
    cve_id: str = Field(..., description="CVE identifier")
    name: str
    description: Optional[str] = None
    severity: Optional[str] = None
    cvss_score: Optional[float] = Field(None, ge=0.0, le=10.0)
    published: datetime
    modified: datetime
    affected_products: List[str] = Field(default_factory=list)
    references: List[Dict[str, Any]] = Field(default_factory=list)


class ThreatReportModel(BaseModel):
    """Threat Intelligence Report model"""
    id: str
    title: str
    description: str
    published: datetime
    modified: datetime
    confidence: int = Field(ge=0, le=100)
    report_types: List[str] = Field(default_factory=list)
    threat_level: ThreatLevel
    labels: List[str] = Field(default_factory=list)
    external_references: List[Dict[str, Any]] = Field(default_factory=list)
    object_refs: List[str] = Field(default_factory=list, description="References to related STIX objects")


class RelationshipModel(BaseModel):
    """STIX Relationship model"""
    id: str
    relationship_type: str = Field(..., description="Type of relationship (e.g., 'indicates', 'uses', 'targets')")
    source_ref: str = Field(..., description="ID of source object")
    target_ref: str = Field(..., description="ID of target object")
    description: Optional[str] = None
    first_seen: datetime
    last_seen: datetime
    confidence: int = Field(ge=0, le=100)


class STIXBundleModel(BaseModel):
    """STIX 2.1 Bundle model"""
    type: str = "bundle"
    id: str
    spec_version: str = "2.1"
    objects: List[Dict[str, Any]] = Field(default_factory=list)
    created: Optional[datetime] = None
    modified: Optional[datetime] = None
