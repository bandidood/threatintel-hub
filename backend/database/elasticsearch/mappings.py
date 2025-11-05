"""
ElasticSearch Index Mappings for ThreatIntel Hub
Defines schemas for storing indicators of compromise
"""

IOC_INDEX_MAPPING = {
    "settings": {
        "number_of_shards": 2,
        "number_of_replicas": 1,
        "analysis": {
            "analyzer": {
                "threat_analyzer": {
                    "type": "custom",
                    "tokenizer": "standard",
                    "filter": ["lowercase", "stop"]
                }
            }
        }
    },
    "mappings": {
        "properties": {
            "id": {"type": "keyword"},
            "type": {
                "type": "keyword",
                "fields": {
                    "text": {"type": "text"}
                }
            },
            "value": {
                "type": "keyword",
                "fields": {
                    "text": {"type": "text", "analyzer": "threat_analyzer"}
                }
            },
            "pattern": {"type": "text"},
            "pattern_type": {"type": "keyword"},
            "confidence": {"type": "integer"},
            "threat_level": {"type": "keyword"},
            "first_seen": {"type": "date"},
            "last_seen": {"type": "date"},
            "tags": {"type": "keyword"},
            "source": {"type": "keyword"},
            "description": {"type": "text", "analyzer": "threat_analyzer"},
            "tlp": {"type": "keyword"},
            "created": {"type": "date"},
            "modified": {"type": "date"},
            "stix_id": {"type": "keyword"},
            "external_references": {
                "type": "nested",
                "properties": {
                    "source_name": {"type": "keyword"},
                    "external_id": {"type": "keyword"},
                    "url": {"type": "keyword"}
                }
            },
            "kill_chain_phases": {
                "type": "nested",
                "properties": {
                    "kill_chain_name": {"type": "keyword"},
                    "phase_name": {"type": "keyword"}
                }
            },
            "metadata": {
                "type": "object",
                "dynamic": True
            }
        }
    }
}

THREAT_ACTOR_INDEX_MAPPING = {
    "settings": {
        "number_of_shards": 1,
        "number_of_replicas": 1
    },
    "mappings": {
        "properties": {
            "id": {"type": "keyword"},
            "name": {
                "type": "text",
                "fields": {
                    "keyword": {"type": "keyword"}
                }
            },
            "aliases": {"type": "keyword"},
            "description": {"type": "text"},
            "threat_level": {"type": "keyword"},
            "country": {"type": "keyword"},
            "motivation": {"type": "keyword"},
            "sophistication": {"type": "keyword"},
            "first_seen": {"type": "date"},
            "last_seen": {"type": "date"},
            "industries": {"type": "keyword"},
            "targeted_countries": {"type": "keyword"},
            "tools": {"type": "keyword"},
            "techniques": {"type": "keyword"},
            "stix_id": {"type": "keyword"},
            "created": {"type": "date"},
            "modified": {"type": "date"}
        }
    }
}

ATTACK_PATTERN_INDEX_MAPPING = {
    "settings": {
        "number_of_shards": 1,
        "number_of_replicas": 1
    },
    "mappings": {
        "properties": {
            "id": {"type": "keyword"},
            "mitre_id": {"type": "keyword"},
            "name": {
                "type": "text",
                "fields": {
                    "keyword": {"type": "keyword"}
                }
            },
            "description": {"type": "text"},
            "tactics": {"type": "keyword"},
            "techniques": {"type": "keyword"},
            "platforms": {"type": "keyword"},
            "data_sources": {"type": "keyword"},
            "detection": {"type": "text"},
            "kill_chain_phases": {"type": "keyword"},
            "stix_id": {"type": "keyword"},
            "created": {"type": "date"},
            "modified": {"type": "date"}
        }
    }
}

THREAT_REPORT_INDEX_MAPPING = {
    "settings": {
        "number_of_shards": 1,
        "number_of_replicas": 1
    },
    "mappings": {
        "properties": {
            "id": {"type": "keyword"},
            "title": {
                "type": "text",
                "fields": {
                    "keyword": {"type": "keyword"}
                }
            },
            "description": {"type": "text"},
            "published": {"type": "date"},
            "confidence": {"type": "integer"},
            "tlp": {"type": "keyword"},
            "report_type": {"type": "keyword"},
            "source": {"type": "keyword"},
            "author": {"type": "keyword"},
            "tags": {"type": "keyword"},
            "indicators": {"type": "keyword"},
            "threat_actors": {"type": "keyword"},
            "attack_patterns": {"type": "keyword"},
            "created": {"type": "date"},
            "modified": {"type": "date"}
        }
    }
}

# Index names
INDICES = {
    "indicators": "threatintel_indicators",
    "threat_actors": "threatintel_threat_actors",
    "attack_patterns": "threatintel_attack_patterns",
    "threat_reports": "threatintel_reports"
}

# Mapping configurations
MAPPINGS = {
    INDICES["indicators"]: IOC_INDEX_MAPPING,
    INDICES["threat_actors"]: THREAT_ACTOR_INDEX_MAPPING,
    INDICES["attack_patterns"]: ATTACK_PATTERN_INDEX_MAPPING,
    INDICES["threat_reports"]: THREAT_REPORT_INDEX_MAPPING
}
