"""
Indicator Service for ElasticSearch operations
"""
from elasticsearch import AsyncElasticsearch
from typing import List, Optional
from datetime import datetime
from loguru import logger

from models.stix_models import IndicatorModel, IndicatorType, ThreatLevel
from api.config import settings


class IndicatorService:
    """Service for managing indicators in ElasticSearch"""
    
    def __init__(self):
        self.es_client = AsyncElasticsearch([settings.ELASTICSEARCH_URL])
        self.index_name = "threatintel_indicators"
    
    async def create_indicator(self, indicator: IndicatorModel) -> IndicatorModel:
        """Create new indicator in ElasticSearch"""
        try:
            doc = indicator.model_dump(mode='json')
            await self.es_client.index(
                index=self.index_name,
                id=indicator.id,
                document=doc
            )
            logger.info(f"Created indicator: {indicator.id} ({indicator.type})")
            return indicator
        except Exception as e:
            logger.error(f"Failed to create indicator: {e}")
            raise
    
    async def get_indicator(self, indicator_id: str) -> Optional[IndicatorModel]:
        """Get indicator by ID"""
        try:
            result = await self.es_client.get(
                index=self.index_name,
                id=indicator_id
            )
            return IndicatorModel(**result['_source'])
        except Exception as e:
            logger.warning(f"Indicator not found: {indicator_id}")
            return None
    
    async def search_indicators(
        self,
        query: Optional[str] = None,
        indicator_type: Optional[IndicatorType] = None,
        threat_level: Optional[ThreatLevel] = None,
        tags: Optional[List[str]] = None,
        limit: int = 100,
        offset: int = 0
    ) -> List[IndicatorModel]:
        """Search indicators with filters"""
        try:
            # Build query
            must_clauses = []
            
            if query:
                must_clauses.append({
                    "multi_match": {
                        "query": query,
                        "fields": ["value", "description", "tags"]
                    }
                })
            
            if indicator_type:
                must_clauses.append({
                    "term": {"type.keyword": indicator_type.value}
                })
            
            if threat_level:
                must_clauses.append({
                    "term": {"threat_level.keyword": threat_level.value}
                })
            
            if tags:
                must_clauses.append({
                    "terms": {"tags.keyword": tags}
                })
            
            search_query = {
                "query": {
                    "bool": {
                        "must": must_clauses if must_clauses else [{"match_all": {}}]
                    }
                },
                "from": offset,
                "size": limit,
                "sort": [{"last_seen": {"order": "desc"}}]
            }
            
            result = await self.es_client.search(
                index=self.index_name,
                body=search_query
            )
            
            indicators = [
                IndicatorModel(**hit['_source'])
                for hit in result['hits']['hits']
            ]
            
            logger.info(f"Found {len(indicators)} indicators")
            return indicators
            
        except Exception as e:
            logger.error(f"Search failed: {e}")
            return []
    
    async def search_by_value(self, value: str) -> Optional[IndicatorModel]:
        """Search indicator by exact value"""
        try:
            result = await self.es_client.search(
                index=self.index_name,
                body={
                    "query": {
                        "term": {"value.keyword": value}
                    }
                }
            )
            
            if result['hits']['total']['value'] > 0:
                return IndicatorModel(**result['hits']['hits'][0]['_source'])
            return None
            
        except Exception as e:
            logger.error(f"Search by value failed: {e}")
            return None
    
    async def update_indicator(self, indicator_id: str, updates: dict) -> bool:
        """Update indicator fields"""
        try:
            await self.es_client.update(
                index=self.index_name,
                id=indicator_id,
                body={"doc": updates}
            )
            logger.info(f"Updated indicator: {indicator_id}")
            return True
        except Exception as e:
            logger.error(f"Update failed: {e}")
            return False
    
    async def delete_indicator(self, indicator_id: str) -> bool:
        """Delete indicator"""
        try:
            await self.es_client.delete(
                index=self.index_name,
                id=indicator_id
            )
            logger.info(f"Deleted indicator: {indicator_id}")
            return True
        except Exception as e:
            logger.error(f"Delete failed: {e}")
            return False
    
    async def bulk_create_indicators(self, indicators: List[IndicatorModel]) -> int:
        """Bulk insert indicators"""
        try:
            actions = []
            for indicator in indicators:
                actions.append({
                    "_index": self.index_name,
                    "_id": indicator.id,
                    "_source": indicator.model_dump(mode='json')
                })
            
            from elasticsearch.helpers import async_bulk
            success, failed = await async_bulk(self.es_client, actions)
            
            logger.info(f"Bulk insert: {success} succeeded, {failed} failed")
            return success
            
        except Exception as e:
            logger.error(f"Bulk insert failed: {e}")
            return 0
    
    async def get_statistics(self) -> dict:
        """Get indicator statistics"""
        try:
            result = await self.es_client.search(
                index=self.index_name,
                body={
                    "size": 0,
                    "aggs": {
                        "by_type": {
                            "terms": {"field": "type.keyword"}
                        },
                        "by_threat_level": {
                            "terms": {"field": "threat_level.keyword"}
                        },
                        "by_source": {
                            "terms": {"field": "source.keyword", "size": 10}
                        }
                    }
                }
            )
            
            return {
                "total": result['hits']['total']['value'],
                "by_type": {
                    bucket['key']: bucket['doc_count']
                    for bucket in result['aggregations']['by_type']['buckets']
                },
                "by_threat_level": {
                    bucket['key']: bucket['doc_count']
                    for bucket in result['aggregations']['by_threat_level']['buckets']
                },
                "top_sources": [
                    {"source": bucket['key'], "count": bucket['doc_count']}
                    for bucket in result['aggregations']['by_source']['buckets']
                ]
            }
            
        except Exception as e:
            logger.error(f"Statistics query failed: {e}")
            return {}
    
    async def close(self):
        """Close ElasticSearch connection"""
        await self.es_client.close()
