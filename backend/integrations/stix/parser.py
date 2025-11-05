"""
STIX 2.1 Parser for ThreatIntel Hub
Parses STIX bundles and extracts threat intelligence data
"""
from typing import Dict, List, Any
from stix2 import parse, Bundle, Indicator as STIXIndicator
from loguru import logger
import json

class STIXParser:
    """Parser for STIX 2.1 bundles"""
    
    def __init__(self):
        self.supported_types = [
            'indicator',
            'threat-actor',
            'malware',
            'attack-pattern',
            'campaign',
            'course-of-action',
            'identity',
            'relationship'
        ]
    
    def parse_bundle(self, bundle_data: str) -> Dict[str, List[Dict]]:
        """
        Parse STIX bundle and extract objects
        
        Args:
            bundle_data: STIX bundle as JSON string
            
        Returns:
            Dictionary of STIX objects organized by type
        """
        try:
            bundle = parse(bundle_data, allow_custom=True)
            
            result = {obj_type: [] for obj_type in self.supported_types}
            
            for obj in bundle.objects:
                obj_type = obj.type
                if obj_type in self.supported_types:
                    result[obj_type].append(self._extract_object_data(obj))
            
            logger.info(f"Parsed STIX bundle with {len(bundle.objects)} objects")
            return result
            
        except Exception as e:
            logger.error(f"Error parsing STIX bundle: {e}")
            raise
    
    def _extract_object_data(self, obj: Any) -> Dict:
        """Extract relevant data from STIX object"""
        data = {
            'id': obj.id,
            'type': obj.type,
            'created': str(obj.created),
            'modified': str(obj.modified)
        }
        
        # Extract type-specific fields
        if obj.type == 'indicator':
            data.update({
                'pattern': obj.pattern,
                'pattern_type': obj.pattern_type,
                'valid_from': str(obj.valid_from),
                'indicator_types': obj.get('indicator_types', [])
            })
        
        elif obj.type == 'threat-actor':
            data.update({
                'name': obj.name,
                'description': obj.get('description', ''),
                'aliases': obj.get('aliases', []),
                'threat_actor_types': obj.get('threat_actor_types', [])
            })
        
        elif obj.type == 'attack-pattern':
            data.update({
                'name': obj.name,
                'description': obj.get('description', ''),
                'kill_chain_phases': obj.get('kill_chain_phases', []),
                'external_references': obj.get('external_references', [])
            })
        
        elif obj.type == 'relationship':
            data.update({
                'relationship_type': obj.relationship_type,
                'source_ref': obj.source_ref,
                'target_ref': obj.target_ref
            })
        
        return data
    
    def extract_indicators(self, bundle_data: str) -> List[Dict]:
        """Extract only indicators from bundle"""
        parsed = self.parse_bundle(bundle_data)
        return parsed.get('indicator', [])
    
    def extract_relationships(self, bundle_data: str) -> List[Dict]:
        """Extract relationships for graph database"""
        parsed = self.parse_bundle(bundle_data)
        return parsed.get('relationship', [])
    
    def validate_bundle(self, bundle_data: str) -> bool:
        """Validate STIX bundle format"""
        try:
            bundle = parse(bundle_data, allow_custom=True)
            return bundle.type == 'bundle'
        except Exception as e:
            logger.error(f"Invalid STIX bundle: {e}")
            return False
