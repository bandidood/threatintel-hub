"""
Configuration settings for ThreatIntel Hub
"""
from pydantic_settings import BaseSettings
from typing import List

class Settings(BaseSettings):
    """Application settings"""
    
    # API Configuration
    API_VERSION: str = "v1"
    PROJECT_NAME: str = "ThreatIntel Hub"
    
    # Database URLs
    ELASTICSEARCH_URL: str = "http://localhost:9200"
    NEO4J_URI: str = "bolt://localhost:7687"
    NEO4J_USER: str = "neo4j"
    NEO4J_PASSWORD: str = "threatintel123"
    REDIS_URL: str = "redis://localhost:6379"
    
    # OpenCTI Configuration
    OPENCTI_URL: str = "http://localhost:8080"
    OPENCTI_TOKEN: str = ""
    
    # External APIs
    OTX_API_KEY: str = ""
    MITRE_ATTACK_URL: str = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
    SHODAN_API_KEY: str = ""
    VIRUSTOTAL_API_KEY: str = ""
    ABUSEIPDB_API_KEY: str = ""
    
    # Security
    BACKEND_SECRET_KEY: str = "change-me-in-production"
    JWT_SECRET: str = "change-me-in-production"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    
    # CORS
    CORS_ORIGINS: List[str] = ["http://localhost:3000", "http://localhost:8080"]
    
    # Logging
    LOG_LEVEL: str = "INFO"
    LOG_FILE: str = "logs/threatintel.log"
    
    # Rate Limiting
    ENABLE_RATE_LIMITING: bool = True
    MAX_REQUESTS_PER_MINUTE: int = 60
    
    # STIX/TAXII
    TAXII_DISCOVERY_URL: str = ""
    TAXII_USERNAME: str = ""
    TAXII_PASSWORD: str = ""
    
    # Monitoring
    ENABLE_PROMETHEUS: bool = False
    PROMETHEUS_PORT: int = 9090
    
    class Config:
        env_file = ".env"
        case_sensitive = True

settings = Settings()
