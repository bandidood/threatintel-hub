"""
AlienVault OTX (Open Threat Exchange) Connector
Fetches threat intelligence from AlienVault OTX platform
"""
from OTXv2 import OTXv2
from typing import List, Dict, Optional
from loguru import logger
from datetime import datetime, timedelta

class OTXConnector:
    """Connector for AlienVault OTX API"""
    
    def __init__(self, api_key: str):
        """
        Initialize OTX connector
        
        Args:
            api_key: AlienVault OTX API key
        """
        self.api_key = api_key
        self.otx = OTXv2(api_key)
        logger.info("Initialized AlienVault OTX connector")
    
    def get_subscribed_pulses(self, modified_since: Optional[datetime] = None, limit: int = 20) -> List[Dict]:
        """
        Get pulses from subscribed feeds
        
        Args:
            modified_since: Only get pulses modified after this date
            limit: Maximum number of pulses to retrieve
            
        Returns:
            List of pulse data
        """
        try:
            if modified_since:
                timestamp = modified_since.isoformat()
                pulses = self.otx.getsince(timestamp, limit=limit)
            else:
                pulses = self.otx.getall(limit=limit)
            
            result = []
            for pulse in pulses:
                result.append(self._extract_pulse_data(pulse))
            
            logger.info(f"Retrieved {len(result)} pulses from OTX")
            return result
            
        except Exception as e:
            logger.error(f"Error fetching OTX pulses: {e}")
            return []
    
    def search_pulses(self, query: str, limit: int = 10) -> List[Dict]:
        """
        Search for pulses by query
        
        Args:
            query: Search query
            limit: Maximum results
            
        Returns:
            List of matching pulses
        """
        try:
            results = self.otx.search_pulses(query, max_results=limit)
            return [self._extract_pulse_data(p) for p in results.get('results', [])]
        except Exception as e:
            logger.error(f"Error searching OTX: {e}")
            return []
    
    def get_pulse_details(self, pulse_id: str) -> Optional[Dict]:
        """Get detailed information about a pulse"""
        try:
            pulse = self.otx.get_pulse_details(pulse_id)
            return self._extract_pulse_data(pulse)
        except Exception as e:
            logger.error(f"Error getting pulse details: {e}")
            return None
    
    def get_indicators_by_type(self, pulse_id: str, indicator_type: str) -> List[Dict]:
        """
        Get indicators of specific type from pulse
        
        Args:
            pulse_id: Pulse identifier
            indicator_type: Type of indicator (IPv4, domain, FileHash-SHA256, etc.)
            
        Returns:
            List of indicators
        """
        try:
            pulse = self.otx.get_pulse_details(pulse_id)
            indicators = pulse.get('indicators', [])
            
            filtered = [
                self._extract_indicator_data(ind)
                for ind in indicators
                if ind.get('type') == indicator_type
            ]
            
            return filtered
        except Exception as e:
            logger.error(f"Error getting indicators: {e}")
            return []
    
    def get_ip_reputation(self, ip: str) -> Dict:
        """Get reputation data for IP address"""
        try:
            return self.otx.get_indicator_details_full(
                indicator_type=OTXv2.IndicatorTypes.IPv4,
                indicator=ip
            )
        except Exception as e:
            logger.error(f"Error getting IP reputation: {e}")
            return {}
    
    def get_domain_reputation(self, domain: str) -> Dict:
        """Get reputation data for domain"""
        try:
            return self.otx.get_indicator_details_full(
                indicator_type=OTXv2.IndicatorTypes.DOMAIN,
                indicator=domain
            )
        except Exception as e:
            logger.error(f"Error getting domain reputation: {e}")
            return {}
    
    def get_file_reputation(self, file_hash: str) -> Dict:
        """Get reputation data for file hash"""
        try:
            return self.otx.get_indicator_details_full(
                indicator_type=OTXv2.IndicatorTypes.FILE_HASH_SHA256,
                indicator=file_hash
            )
        except Exception as e:
            logger.error(f"Error getting file reputation: {e}")
            return {}
    
    def _extract_pulse_data(self, pulse: Dict) -> Dict:
        """Extract relevant data from pulse"""
        return {
            'id': pulse.get('id'),
            'name': pulse.get('name'),
            'description': pulse.get('description', ''),
            'created': pulse.get('created'),
            'modified': pulse.get('modified'),
            'author': pulse.get('author_name'),
            'tags': pulse.get('tags', []),
            'tlp': pulse.get('TLP', 'white'),
            'adversary': pulse.get('adversary', ''),
            'targeted_countries': pulse.get('targeted_countries', []),
            'industries': pulse.get('industries', []),
            'indicator_count': pulse.get('indicator_count', 0),
            'indicators': [self._extract_indicator_data(ind) for ind in pulse.get('indicators', [])]
        }
    
    def _extract_indicator_data(self, indicator: Dict) -> Dict:
        """Extract relevant data from indicator"""
        return {
            'id': indicator.get('id'),
            'type': indicator.get('type'),
            'indicator': indicator.get('indicator'),
            'description': indicator.get('description', ''),
            'created': indicator.get('created'),
            'content': indicator.get('content', ''),
            'title': indicator.get('title', '')
        }
    
    def get_latest_indicators(self, hours: int = 24, limit: int = 100) -> List[Dict]:
        """
        Get latest indicators from last N hours
        
        Args:
            hours: Number of hours to look back
            limit: Maximum indicators to return
            
        Returns:
            List of indicators
        """
        modified_since = datetime.now() - timedelta(hours=hours)
        pulses = self.get_subscribed_pulses(modified_since=modified_since, limit=limit)
        
        # Flatten indicators from all pulses
        indicators = []
        for pulse in pulses:
            indicators.extend(pulse.get('indicators', []))
        
        return indicators[:limit]
