"""
MITRE ATT&CK Framework Connector
Fetches tactics, techniques, and procedures (TTPs) from MITRE ATT&CK
"""
from mitreattack.stix20 import MitreAttackData
from typing import List, Dict, Optional
from loguru import logger
import httpx

class MITREConnector:
    """Connector for MITRE ATT&CK framework"""
    
    def __init__(self, data_url: str = None):
        """
        Initialize MITRE connector
        
        Args:
            data_url: URL to MITRE ATT&CK JSON data (optional)
        """
        self.data_url = data_url or "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
        self.attack_data = None
        logger.info("Initialized MITRE ATT&CK connector")
    
    async def load_data(self):
        """Load MITRE ATT&CK data"""
        try:
            self.attack_data = MitreAttackData(self.data_url)
            logger.info("Loaded MITRE ATT&CK data")
        except Exception as e:
            logger.error(f"Error loading MITRE data: {e}")
    
    def get_techniques(self, tactic: Optional[str] = None) -> List[Dict]:
        """
        Get all techniques, optionally filtered by tactic
        
        Args:
            tactic: Filter by tactic name (e.g., 'initial-access')
            
        Returns:
            List of technique data
        """
        if not self.attack_data:
            logger.warning("MITRE data not loaded")
            return []
        
        try:
            techniques = self.attack_data.get_techniques()
            
            result = []
            for technique in techniques:
                tech_data = self._extract_technique_data(technique)
                
                # Filter by tactic if specified
                if tactic:
                    if tactic in [t.lower() for t in tech_data.get('tactics', [])]:
                        result.append(tech_data)
                else:
                    result.append(tech_data)
            
            logger.info(f"Retrieved {len(result)} techniques")
            return result
            
        except Exception as e:
            logger.error(f"Error getting techniques: {e}")
            return []
    
    def get_technique_by_id(self, technique_id: str) -> Optional[Dict]:
        """
        Get specific technique by MITRE ID
        
        Args:
            technique_id: MITRE technique ID (e.g., 'T1566')
            
        Returns:
            Technique data or None
        """
        if not self.attack_data:
            return None
        
        try:
            technique = self.attack_data.get_object_by_attack_id(technique_id, 'attack-pattern')
            if technique:
                return self._extract_technique_data(technique)
            return None
        except Exception as e:
            logger.error(f"Error getting technique {technique_id}: {e}")
            return None
    
    def get_tactics(self) -> List[Dict]:
        """Get all tactics"""
        if not self.attack_data:
            return []
        
        try:
            tactics = self.attack_data.get_tactics()
            return [self._extract_tactic_data(tactic) for tactic in tactics]
        except Exception as e:
            logger.error(f"Error getting tactics: {e}")
            return []
    
    def get_mitigations(self) -> List[Dict]:
        """Get all mitigations"""
        if not self.attack_data:
            return []
        
        try:
            mitigations = self.attack_data.get_mitigations()
            return [self._extract_mitigation_data(m) for m in mitigations]
        except Exception as e:
            logger.error(f"Error getting mitigations: {e}")
            return []
    
    def get_groups(self) -> List[Dict]:
        """Get all threat groups"""
        if not self.attack_data:
            return []
        
        try:
            groups = self.attack_data.get_groups()
            return [self._extract_group_data(g) for g in groups]
        except Exception as e:
            logger.error(f"Error getting groups: {e}")
            return []
    
    def get_software(self) -> List[Dict]:
        """Get all software (malware/tools)"""
        if not self.attack_data:
            return []
        
        try:
            software = self.attack_data.get_software()
            return [self._extract_software_data(s) for s in software]
        except Exception as e:
            logger.error(f"Error getting software: {e}")
            return []
    
    def search_techniques(self, query: str) -> List[Dict]:
        """
        Search techniques by name or description
        
        Args:
            query: Search query
            
        Returns:
            List of matching techniques
        """
        techniques = self.get_techniques()
        query_lower = query.lower()
        
        return [
            t for t in techniques
            if query_lower in t['name'].lower() or query_lower in t.get('description', '').lower()
        ]
    
    def _extract_technique_data(self, technique) -> Dict:
        """Extract relevant data from technique object"""
        return {
            'id': technique.get('id'),
            'mitre_id': self._get_external_id(technique),
            'name': technique.get('name'),
            'description': technique.get('description', ''),
            'tactics': self._get_kill_chain_phases(technique),
            'platforms': technique.get('x_mitre_platforms', []),
            'data_sources': technique.get('x_mitre_data_sources', []),
            'detection': technique.get('x_mitre_detection', ''),
            'created': str(technique.get('created')),
            'modified': str(technique.get('modified'))
        }
    
    def _extract_tactic_data(self, tactic) -> Dict:
        """Extract relevant data from tactic object"""
        return {
            'id': tactic.get('id'),
            'mitre_id': self._get_external_id(tactic),
            'name': tactic.get('name'),
            'description': tactic.get('description', ''),
            'shortname': tactic.get('x_mitre_shortname', '')
        }
    
    def _extract_mitigation_data(self, mitigation) -> Dict:
        """Extract relevant data from mitigation object"""
        return {
            'id': mitigation.get('id'),
            'mitre_id': self._get_external_id(mitigation),
            'name': mitigation.get('name'),
            'description': mitigation.get('description', '')
        }
    
    def _extract_group_data(self, group) -> Dict:
        """Extract relevant data from group object"""
        return {
            'id': group.get('id'),
            'mitre_id': self._get_external_id(group),
            'name': group.get('name'),
            'aliases': group.get('aliases', []),
            'description': group.get('description', '')
        }
    
    def _extract_software_data(self, software) -> Dict:
        """Extract relevant data from software object"""
        return {
            'id': software.get('id'),
            'mitre_id': self._get_external_id(software),
            'name': software.get('name'),
            'type': software.get('type'),
            'description': software.get('description', ''),
            'platforms': software.get('x_mitre_platforms', [])
        }
    
    def _get_external_id(self, obj) -> str:
        """Get MITRE external ID from object"""
        external_refs = obj.get('external_references', [])
        for ref in external_refs:
            if ref.get('source_name') == 'mitre-attack':
                return ref.get('external_id', '')
        return ''
    
    def _get_kill_chain_phases(self, obj) -> List[str]:
        """Extract kill chain phases (tactics) from object"""
        phases = obj.get('kill_chain_phases', [])
        return [phase.get('phase_name', '') for phase in phases]
