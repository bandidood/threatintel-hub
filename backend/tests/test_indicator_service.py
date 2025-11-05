"""
Unit tests for Indicator Service
"""
import pytest
from datetime import datetime
from unittest.mock import AsyncMock, MagicMock, patch

from services.indicator_service import IndicatorService
from models.stix_models import IndicatorModel, IndicatorType, ThreatLevel


@pytest.fixture
def mock_es_client():
    """Mock ElasticSearch client"""
    with patch('services.indicator_service.AsyncElasticsearch') as mock:
        client = AsyncMock()
        mock.return_value = client
        yield client


@pytest.fixture
def indicator_service(mock_es_client):
    """Create indicator service with mocked ES client"""
    return IndicatorService()


@pytest.fixture
def sample_indicator():
    """Sample indicator for testing"""
    return IndicatorModel(
        id="indicator--test-123",
        type=IndicatorType.IPV4,
        value="192.168.1.100",
        confidence=85,
        threat_level=ThreatLevel.HIGH,
        first_seen=datetime.now(),
        last_seen=datetime.now(),
        valid_from=datetime.now(),
        tags=["malware", "c2"],
        source="test_source"
    )


@pytest.mark.asyncio
async def test_create_indicator(indicator_service, mock_es_client, sample_indicator):
    """Test creating an indicator"""
    mock_es_client.index = AsyncMock()
    
    result = await indicator_service.create_indicator(sample_indicator)
    
    assert result.id == sample_indicator.id
    assert result.value == "192.168.1.100"
    mock_es_client.index.assert_called_once()


@pytest.mark.asyncio
async def test_get_indicator(indicator_service, mock_es_client, sample_indicator):
    """Test retrieving an indicator by ID"""
    mock_es_client.get = AsyncMock(return_value={
        '_source': sample_indicator.model_dump(mode='json')
    })
    
    result = await indicator_service.get_indicator("indicator--test-123")
    
    assert result is not None
    assert result.id == sample_indicator.id
    assert result.value == "192.168.1.100"


@pytest.mark.asyncio
async def test_get_indicator_not_found(indicator_service, mock_es_client):
    """Test retrieving non-existent indicator"""
    mock_es_client.get = AsyncMock(side_effect=Exception("Not found"))
    
    result = await indicator_service.get_indicator("non-existent")
    
    assert result is None


@pytest.mark.asyncio
async def test_search_indicators(indicator_service, mock_es_client, sample_indicator):
    """Test searching indicators"""
    mock_es_client.search = AsyncMock(return_value={
        'hits': {
            'hits': [
                {'_source': sample_indicator.model_dump(mode='json')}
            ]
        }
    })
    
    results = await indicator_service.search_indicators(
        query="192.168",
        indicator_type=IndicatorType.IPV4,
        threat_level=ThreatLevel.HIGH
    )
    
    assert len(results) == 1
    assert results[0].value == "192.168.1.100"


@pytest.mark.asyncio
async def test_search_by_value(indicator_service, mock_es_client, sample_indicator):
    """Test searching indicator by exact value"""
    mock_es_client.search = AsyncMock(return_value={
        'hits': {
            'total': {'value': 1},
            'hits': [
                {'_source': sample_indicator.model_dump(mode='json')}
            ]
        }
    })
    
    result = await indicator_service.search_by_value("192.168.1.100")
    
    assert result is not None
    assert result.value == "192.168.1.100"


@pytest.mark.asyncio
async def test_update_indicator(indicator_service, mock_es_client):
    """Test updating an indicator"""
    mock_es_client.update = AsyncMock()
    
    result = await indicator_service.update_indicator(
        "indicator--test-123",
        {"confidence": 90, "threat_level": "critical"}
    )
    
    assert result is True
    mock_es_client.update.assert_called_once()


@pytest.mark.asyncio
async def test_delete_indicator(indicator_service, mock_es_client):
    """Test deleting an indicator"""
    mock_es_client.delete = AsyncMock()
    
    result = await indicator_service.delete_indicator("indicator--test-123")
    
    assert result is True
    mock_es_client.delete.assert_called_once()


@pytest.mark.asyncio
async def test_bulk_create_indicators(indicator_service, mock_es_client, sample_indicator):
    """Test bulk creating indicators"""
    indicators = [sample_indicator] * 10
    
    with patch('services.indicator_service.async_bulk', new_callable=AsyncMock) as mock_bulk:
        mock_bulk.return_value = (10, 0)
        
        result = await indicator_service.bulk_create_indicators(indicators)
        
        assert result == 10
        mock_bulk.assert_called_once()


@pytest.mark.asyncio
async def test_get_statistics(indicator_service, mock_es_client):
    """Test getting indicator statistics"""
    mock_es_client.search = AsyncMock(return_value={
        'hits': {'total': {'value': 100}},
        'aggregations': {
            'by_type': {
                'buckets': [
                    {'key': 'ipv4-addr', 'doc_count': 50},
                    {'key': 'domain-name', 'doc_count': 30}
                ]
            },
            'by_threat_level': {
                'buckets': [
                    {'key': 'high', 'doc_count': 40},
                    {'key': 'medium', 'doc_count': 60}
                ]
            },
            'by_source': {
                'buckets': [
                    {'key': 'otx', 'doc_count': 70},
                    {'key': 'mitre', 'doc_count': 30}
                ]
            }
        }
    })
    
    stats = await indicator_service.get_statistics()
    
    assert stats['total'] == 100
    assert 'ipv4-addr' in stats['by_type']
    assert stats['by_type']['ipv4-addr'] == 50
    assert len(stats['top_sources']) == 2
