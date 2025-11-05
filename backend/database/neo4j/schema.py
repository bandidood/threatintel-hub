"""
Neo4j Graph Schema for ThreatIntel Hub
Defines nodes, relationships, and constraints for threat intelligence graph
"""

# Node labels
NODE_LABELS = [
    "Indicator",
    "ThreatActor", 
    "AttackPattern",
    "Malware",
    "Campaign",
    "Vulnerability",
    "TTP",  # Tactics, Techniques, and Procedures
    "Asset",
    "Organization"
]

# Relationship types
RELATIONSHIP_TYPES = [
    "INDICATES",           # Indicator -> ThreatActor
    "USES",                # ThreatActor -> AttackPattern/Malware
    "TARGETS",             # ThreatActor -> Organization/Asset
    "EXPLOITS",            # AttackPattern -> Vulnerability
    "ATTRIBUTED_TO",       # Campaign -> ThreatActor
    "PART_OF",             # AttackPattern -> TTP
    "MITIGATES",           # Action -> Vulnerability
    "RELATED_TO",          # Generic relationship
    "OBSERVED_IN"          # Indicator -> Campaign
]

# Cypher queries for schema initialization
SCHEMA_QUERIES = [
    # Create constraints for unique IDs
    "CREATE CONSTRAINT indicator_id IF NOT EXISTS FOR (i:Indicator) REQUIRE i.id IS UNIQUE",
    "CREATE CONSTRAINT threat_actor_id IF NOT EXISTS FOR (t:ThreatActor) REQUIRE t.id IS UNIQUE",
    "CREATE CONSTRAINT attack_pattern_id IF NOT EXISTS FOR (a:AttackPattern) REQUIRE a.id IS UNIQUE",
    "CREATE CONSTRAINT malware_id IF NOT EXISTS FOR (m:Malware) REQUIRE m.id IS UNIQUE",
    "CREATE CONSTRAINT campaign_id IF NOT EXISTS FOR (c:Campaign) REQUIRE c.id IS UNIQUE",
    "CREATE CONSTRAINT vulnerability_id IF NOT EXISTS FOR (v:Vulnerability) REQUIRE v.id IS UNIQUE",
    
    # Create indexes for common queries
    "CREATE INDEX indicator_type IF NOT EXISTS FOR (i:Indicator) ON (i.type)",
    "CREATE INDEX indicator_value IF NOT EXISTS FOR (i:Indicator) ON (i.value)",
    "CREATE INDEX threat_actor_name IF NOT EXISTS FOR (t:ThreatActor) ON (t.name)",
    "CREATE INDEX attack_pattern_mitre_id IF NOT EXISTS FOR (a:AttackPattern) ON (a.mitre_id)",
    "CREATE INDEX malware_name IF NOT EXISTS FOR (m:Malware) ON (m.name)",
    
    # Full-text search indexes
    "CREATE FULLTEXT INDEX indicator_search IF NOT EXISTS FOR (i:Indicator) ON EACH [i.value, i.description]",
    "CREATE FULLTEXT INDEX threat_actor_search IF NOT EXISTS FOR (t:ThreatActor) ON EACH [t.name, t.description]",
    "CREATE FULLTEXT INDEX attack_pattern_search IF NOT EXISTS FOR (a:AttackPattern) ON EACH [a.name, a.description]"
]

# Example Cypher queries for common operations
QUERY_TEMPLATES = {
    # Create indicator node
    "create_indicator": """
        MERGE (i:Indicator {id: $id})
        SET i.type = $type,
            i.value = $value,
            i.confidence = $confidence,
            i.threat_level = $threat_level,
            i.first_seen = datetime($first_seen),
            i.last_seen = datetime($last_seen),
            i.tags = $tags,
            i.source = $source
        RETURN i
    """,
    
    # Create threat actor node
    "create_threat_actor": """
        MERGE (t:ThreatActor {id: $id})
        SET t.name = $name,
            t.aliases = $aliases,
            t.description = $description,
            t.threat_level = $threat_level,
            t.country = $country,
            t.first_seen = datetime($first_seen)
        RETURN t
    """,
    
    # Create attack pattern node
    "create_attack_pattern": """
        MERGE (a:AttackPattern {id: $id})
        SET a.mitre_id = $mitre_id,
            a.name = $name,
            a.description = $description,
            a.tactics = $tactics,
            a.techniques = $techniques,
            a.platforms = $platforms
        RETURN a
    """,
    
    # Create relationship between indicator and threat actor
    "link_indicator_to_threat_actor": """
        MATCH (i:Indicator {id: $indicator_id})
        MATCH (t:ThreatActor {id: $threat_actor_id})
        MERGE (i)-[r:INDICATES {
            confidence: $confidence,
            first_seen: datetime($first_seen)
        }]->(t)
        RETURN r
    """,
    
    # Create relationship between threat actor and attack pattern
    "link_threat_actor_to_attack_pattern": """
        MATCH (t:ThreatActor {id: $threat_actor_id})
        MATCH (a:AttackPattern {id: $attack_pattern_id})
        MERGE (t)-[r:USES {
            frequency: $frequency,
            first_seen: datetime($first_seen)
        }]->(a)
        RETURN r
    """,
    
    # Find threat actors associated with indicator
    "find_threat_actors_by_indicator": """
        MATCH (i:Indicator {value: $indicator_value})-[:INDICATES]->(t:ThreatActor)
        RETURN t
        ORDER BY t.threat_level DESC
        LIMIT $limit
    """,
    
    # Find attack patterns used by threat actor
    "find_attack_patterns_by_threat_actor": """
        MATCH (t:ThreatActor {name: $threat_actor_name})-[:USES]->(a:AttackPattern)
        RETURN a
        ORDER BY a.name
    """,
    
    # Get threat intelligence graph around an indicator
    "get_threat_graph": """
        MATCH path = (i:Indicator {id: $indicator_id})-[*1..3]-(connected)
        RETURN path
        LIMIT $limit
    """,
    
    # Find similar threats based on shared indicators
    "find_similar_threats": """
        MATCH (t1:ThreatActor {id: $threat_actor_id})<-[:INDICATES]-(i:Indicator)-[:INDICATES]->(t2:ThreatActor)
        WHERE t1 <> t2
        WITH t2, count(i) as shared_indicators
        RETURN t2, shared_indicators
        ORDER BY shared_indicators DESC
        LIMIT $limit
    """,
    
    # Get MITRE ATT&CK techniques for threat actor
    "get_mitre_techniques": """
        MATCH (t:ThreatActor {id: $threat_actor_id})-[:USES]->(a:AttackPattern)
        WHERE a.mitre_id IS NOT NULL
        RETURN a.mitre_id, a.name, a.tactics
        ORDER BY a.tactics
    """,
    
    # Full-text search across threat intelligence
    "fulltext_search": """
        CALL db.index.fulltext.queryNodes($index_name, $query)
        YIELD node, score
        RETURN node, score
        LIMIT $limit
    """
}

# Statistics queries
STATS_QUERIES = {
    "indicator_count_by_type": """
        MATCH (i:Indicator)
        RETURN i.type as type, count(i) as count
        ORDER BY count DESC
    """,
    
    "top_threat_actors": """
        MATCH (t:ThreatActor)<-[:INDICATES]-(i:Indicator)
        WITH t, count(i) as indicator_count
        RETURN t.name, t.threat_level, indicator_count
        ORDER BY indicator_count DESC
        LIMIT $limit
    """,
    
    "most_used_techniques": """
        MATCH (a:AttackPattern)<-[:USES]-(t:ThreatActor)
        WITH a, count(t) as usage_count
        RETURN a.mitre_id, a.name, usage_count
        ORDER BY usage_count DESC
        LIMIT $limit
    """
}
