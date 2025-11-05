"""
Threat Actor Service for Neo4j graph operations
"""
from neo4j import AsyncGraphDatabase
from typing import List, Optional, Dict, Any
from datetime import datetime
from loguru import logger

from models.stix_models import ThreatActorModel, ThreatLevel
from api.config import settings


class ThreatActorService:
    """Service for managing threat actors in Neo4j"""
    
    def __init__(self):
        self.driver = AsyncGraphDatabase.driver(
            settings.NEO4J_URI,
            auth=(settings.NEO4J_USER, settings.NEO4J_PASSWORD)
        )
    
    async def create_threat_actor(self, actor: ThreatActorModel) -> ThreatActorModel:
        """Create threat actor node in Neo4j"""
        async with self.driver.session() as session:
            query = """
            CREATE (t:ThreatActor {
                id: $id,
                name: $name,
                aliases: $aliases,
                description: $description,
                threat_level: $threat_level,
                sophistication: $sophistication,
                resource_level: $resource_level,
                primary_motivation: $primary_motivation,
                secondary_motivations: $secondary_motivations,
                country: $country,
                first_seen: $first_seen,
                last_seen: $last_seen,
                goals: $goals,
                labels: $labels
            })
            RETURN t
            """
            
            result = await session.run(
                query,
                id=actor.id,
                name=actor.name,
                aliases=actor.aliases,
                description=actor.description,
                threat_level=actor.threat_level.value,
                sophistication=actor.sophistication,
                resource_level=actor.resource_level,
                primary_motivation=actor.primary_motivation,
                secondary_motivations=actor.secondary_motivations,
                country=actor.country,
                first_seen=actor.first_seen.isoformat(),
                last_seen=actor.last_seen.isoformat(),
                goals=actor.goals,
                labels=actor.labels
            )
            
            logger.info(f"Created threat actor: {actor.name}")
            return actor
    
    async def get_threat_actor(self, actor_id: str) -> Optional[ThreatActorModel]:
        """Get threat actor by ID"""
        async with self.driver.session() as session:
            query = """
            MATCH (t:ThreatActor {id: $id})
            RETURN t
            """
            
            result = await session.run(query, id=actor_id)
            record = await result.single()
            
            if record:
                node = record["t"]
                return ThreatActorModel(
                    id=node["id"],
                    name=node["name"],
                    aliases=node.get("aliases", []),
                    description=node.get("description"),
                    threat_level=ThreatLevel(node["threat_level"]),
                    sophistication=node.get("sophistication"),
                    resource_level=node.get("resource_level"),
                    primary_motivation=node.get("primary_motivation"),
                    secondary_motivations=node.get("secondary_motivations", []),
                    country=node.get("country"),
                    first_seen=datetime.fromisoformat(node["first_seen"]),
                    last_seen=datetime.fromisoformat(node["last_seen"]),
                    goals=node.get("goals", []),
                    labels=node.get("labels", [])
                )
            return None
    
    async def search_threat_actors(
        self,
        name: Optional[str] = None,
        threat_level: Optional[ThreatLevel] = None,
        country: Optional[str] = None,
        limit: int = 50
    ) -> List[ThreatActorModel]:
        """Search threat actors with filters"""
        async with self.driver.session() as session:
            conditions = []
            params = {"limit": limit}
            
            if name:
                conditions.append("t.name CONTAINS $name OR ANY(alias IN t.aliases WHERE alias CONTAINS $name)")
                params["name"] = name
            
            if threat_level:
                conditions.append("t.threat_level = $threat_level")
                params["threat_level"] = threat_level.value
            
            if country:
                conditions.append("t.country = $country")
                params["country"] = country
            
            where_clause = "WHERE " + " AND ".join(conditions) if conditions else ""
            
            query = f"""
            MATCH (t:ThreatActor)
            {where_clause}
            RETURN t
            ORDER BY t.last_seen DESC
            LIMIT $limit
            """
            
            result = await session.run(query, **params)
            actors = []
            
            async for record in result:
                node = record["t"]
                actors.append(ThreatActorModel(
                    id=node["id"],
                    name=node["name"],
                    aliases=node.get("aliases", []),
                    description=node.get("description"),
                    threat_level=ThreatLevel(node["threat_level"]),
                    sophistication=node.get("sophistication"),
                    resource_level=node.get("resource_level"),
                    primary_motivation=node.get("primary_motivation"),
                    secondary_motivations=node.get("secondary_motivations", []),
                    country=node.get("country"),
                    first_seen=datetime.fromisoformat(node["first_seen"]),
                    last_seen=datetime.fromisoformat(node["last_seen"]),
                    goals=node.get("goals", []),
                    labels=node.get("labels", [])
                ))
            
            return actors
    
    async def link_actor_to_indicator(self, actor_id: str, indicator_id: str) -> bool:
        """Create USES relationship between threat actor and indicator"""
        async with self.driver.session() as session:
            query = """
            MATCH (t:ThreatActor {id: $actor_id})
            MATCH (i:Indicator {id: $indicator_id})
            MERGE (t)-[r:USES]->(i)
            SET r.timestamp = $timestamp
            RETURN r
            """
            
            result = await session.run(
                query,
                actor_id=actor_id,
                indicator_id=indicator_id,
                timestamp=datetime.now().isoformat()
            )
            
            record = await result.single()
            return record is not None
    
    async def link_actor_to_attack_pattern(self, actor_id: str, pattern_id: str) -> bool:
        """Create USES relationship between threat actor and attack pattern"""
        async with self.driver.session() as session:
            query = """
            MATCH (t:ThreatActor {id: $actor_id})
            MATCH (a:AttackPattern {id: $pattern_id})
            MERGE (t)-[r:USES]->(a)
            SET r.timestamp = $timestamp
            RETURN r
            """
            
            result = await session.run(
                query,
                actor_id=actor_id,
                pattern_id=pattern_id,
                timestamp=datetime.now().isoformat()
            )
            
            record = await result.single()
            return record is not None
    
    async def get_actor_indicators(self, actor_id: str) -> List[Dict[str, Any]]:
        """Get all indicators used by a threat actor"""
        async with self.driver.session() as session:
            query = """
            MATCH (t:ThreatActor {id: $actor_id})-[:USES]->(i:Indicator)
            RETURN i
            ORDER BY i.last_seen DESC
            """
            
            result = await session.run(query, actor_id=actor_id)
            indicators = []
            
            async for record in result:
                indicators.append(dict(record["i"]))
            
            return indicators
    
    async def get_actor_attack_patterns(self, actor_id: str) -> List[Dict[str, Any]]:
        """Get all attack patterns used by a threat actor"""
        async with self.driver.session() as session:
            query = """
            MATCH (t:ThreatActor {id: $actor_id})-[:USES]->(a:AttackPattern)
            RETURN a
            """
            
            result = await session.run(query, actor_id=actor_id)
            patterns = []
            
            async for record in result:
                patterns.append(dict(record["a"]))
            
            return patterns
    
    async def find_related_actors(self, actor_id: str, limit: int = 10) -> List[Dict[str, Any]]:
        """Find threat actors using similar indicators or techniques"""
        async with self.driver.session() as session:
            query = """
            MATCH (t1:ThreatActor {id: $actor_id})-[:USES]->(shared)<-[:USES]-(t2:ThreatActor)
            WHERE t1 <> t2
            WITH t2, COUNT(DISTINCT shared) as common_count
            RETURN t2, common_count
            ORDER BY common_count DESC
            LIMIT $limit
            """
            
            result = await session.run(query, actor_id=actor_id, limit=limit)
            related = []
            
            async for record in result:
                related.append({
                    "actor": dict(record["t2"]),
                    "common_count": record["common_count"]
                })
            
            return related
    
    async def get_threat_graph(self, actor_id: str, depth: int = 2) -> Dict[str, Any]:
        """Get full threat graph around an actor"""
        async with self.driver.session() as session:
            query = """
            MATCH path = (t:ThreatActor {id: $actor_id})-[*1..$depth]-(connected)
            RETURN path
            LIMIT 100
            """
            
            result = await session.run(query, actor_id=actor_id, depth=depth)
            
            nodes = []
            edges = []
            node_ids = set()
            
            async for record in result:
                path = record["path"]
                for node in path.nodes:
                    if node.id not in node_ids:
                        nodes.append({
                            "id": node.id,
                            "labels": list(node.labels),
                            "properties": dict(node)
                        })
                        node_ids.add(node.id)
                
                for rel in path.relationships:
                    edges.append({
                        "source": rel.start_node.id,
                        "target": rel.end_node.id,
                        "type": rel.type
                    })
            
            return {"nodes": nodes, "edges": edges}
    
    async def close(self):
        """Close Neo4j connection"""
        await self.driver.close()
