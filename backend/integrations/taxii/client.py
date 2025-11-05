"""
TAXII 2.1 Client for ThreatIntel Hub
Connects to TAXII servers and retrieves threat intelligence feeds
"""
from taxii2client.v21 import Server, Collection
from typing import List, Dict, Optional
from loguru import logger
from datetime import datetime, timedelta

class TAXIIClient:
    """Client for TAXII 2.1 servers"""
    
    def __init__(self, discovery_url: str, username: Optional[str] = None, password: Optional[str] = None):
        """
        Initialize TAXII client
        
        Args:
            discovery_url: TAXII discovery endpoint URL
            username: Optional authentication username
            password: Optional authentication password
        """
        self.discovery_url = discovery_url
        self.username = username
        self.password = password
        self.server = None
        
    def connect(self):
        """Connect to TAXII server"""
        try:
            if self.username and self.password:
                self.server = Server(
                    self.discovery_url,
                    user=self.username,
                    password=self.password
                )
            else:
                self.server = Server(self.discovery_url)
                
            logger.info(f"Connected to TAXII server: {self.discovery_url}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to connect to TAXII server: {e}")
            return False
    
    def list_collections(self) -> List[Dict]:
        """List available collections"""
        if not self.server:
            self.connect()
        
        try:
            api_root = self.server.api_roots[0]
            collections = []
            
            for collection in api_root.collections:
                collections.append({
                    'id': collection.id,
                    'title': collection.title,
                    'description': collection.description,
                    'can_read': collection.can_read,
                    'can_write': collection.can_write
                })
            
            logger.info(f"Found {len(collections)} collections")
            return collections
            
        except Exception as e:
            logger.error(f"Error listing collections: {e}")
            return []
    
    def get_collection(self, collection_id: str) -> Optional[Collection]:
        """Get specific collection"""
        if not self.server:
            self.connect()
        
        try:
            api_root = self.server.api_roots[0]
            return api_root.get_collection(collection_id)
        except Exception as e:
            logger.error(f"Error getting collection: {e}")
            return None
    
    def fetch_objects(
        self,
        collection_id: str,
        added_after: Optional[datetime] = None,
        limit: int = 100
    ) -> List[Dict]:
        """
        Fetch objects from collection
        
        Args:
            collection_id: Collection identifier
            added_after: Only fetch objects added after this date
            limit: Maximum number of objects to fetch
            
        Returns:
            List of STIX objects
        """
        collection = self.get_collection(collection_id)
        if not collection:
            return []
        
        try:
            kwargs = {}
            if added_after:
                kwargs['added_after'] = added_after
            
            objects = collection.get_objects(**kwargs)
            
            # Convert to list if needed
            if hasattr(objects, 'objects'):
                objects = objects.objects[:limit]
            else:
                objects = list(objects)[:limit]
            
            logger.info(f"Fetched {len(objects)} objects from collection {collection_id}")
            return objects
            
        except Exception as e:
            logger.error(f"Error fetching objects: {e}")
            return []
    
    def fetch_latest(self, collection_id: str, hours: int = 24) -> List[Dict]:
        """
        Fetch objects from last N hours
        
        Args:
            collection_id: Collection identifier
            hours: Number of hours to look back
            
        Returns:
            List of STIX objects
        """
        added_after = datetime.now() - timedelta(hours=hours)
        return self.fetch_objects(collection_id, added_after=added_after)
    
    def poll_collection(self, collection_id: str) -> List[Dict]:
        """Poll collection for new objects (last 1 hour)"""
        return self.fetch_latest(collection_id, hours=1)
