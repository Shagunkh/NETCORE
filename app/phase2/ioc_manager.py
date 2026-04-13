# app/phase2/ioc_manager.py
"""
Indicator of Compromise (IoC) Manager
Centralized storage and enrichment of threat indicators
"""
import json
import hashlib
from datetime import datetime, timedelta
from typing import Dict, List, Optional
import re

class IOCManager:
    """Manage Indicators of Compromise with automatic enrichment"""
    
    IOC_TYPES = ['ip', 'domain', 'url', 'hash_md5', 'hash_sha256', 'email']
    
    def __init__(self, redis_client):
        self.redis = redis_client
    
    def add_ioc(self, ioc_type: str, value: str, source: str, confidence: float, 
                tags: List[str] = None, expires_hours: int = 168) -> Dict:
        """Add a new Indicator of Compromise"""
        if ioc_type not in self.IOC_TYPES:
            raise ValueError(f"Invalid IOC type. Must be one of: {self.IOC_TYPES}")
        
        # Generate IOC ID
        ioc_id = hashlib.sha256(f"{ioc_type}:{value}".encode()).hexdigest()[:16]
        
        ioc = {
            'id': ioc_id,
            'type': ioc_type,
            'value': value,
            'source': source,
            'confidence': confidence,
            'tags': tags or [],
            'first_seen': datetime.now().isoformat(),
            'last_seen': datetime.now().isoformat(),
            'hits': 0,
            'active': True
        }
        
        # Store in Redis
        self.redis.client.hset(f"ioc:{ioc_type}:{value}", mapping=ioc)
        self.redis.client.expire(f"ioc:{ioc_type}:{value}", expires_hours * 3600)
        
        # Add to index
        self.redis.client.sadd(f"ioc:type:{ioc_type}", value)
        self.redis.client.sadd("ioc:all", ioc_id)
        
        # Check for matches with existing alerts
        self._check_matches(value)
        
        return ioc
    
    def get_ioc(self, ioc_type: str, value: str) -> Optional[Dict]:
        """Retrieve an IOC"""
        data = self.redis.client.hgetall(f"ioc:{ioc_type}:{value}")
        if data:
            return dict(data)
        return None
    
    def search_iocs(self, query: str) -> List[Dict]:
        """Search for IOCs matching query"""
        results = []
        
        for ioc_type in self.IOC_TYPES:
            values = self.redis.client.smembers(f"ioc:type:{ioc_type}")
            for value in values:
                if query.lower() in value.lower():
                    ioc = self.get_ioc(ioc_type, value)
                    if ioc:
                        results.append(ioc)
        
        return results
    
    def get_threat_intel_feed(self) -> List[Dict]:
        """Get all active IOCs as threat intelligence feed"""
        iocs = []
        
        for ioc_type in self.IOC_TYPES:
            values = self.redis.client.smembers(f"ioc:type:{ioc_type}")
            for value in values:
                ioc = self.get_ioc(ioc_type, value)
                if ioc and ioc.get('active') == 'True':
                    iocs.append(ioc)
        
        # Sort by confidence
        iocs.sort(key=lambda x: float(x.get('confidence', 0)), reverse=True)
        
        return iocs
    
    def update_ioc_hit(self, ioc_type: str, value: str):
        """Record a hit on an IOC"""
        ioc = self.get_ioc(ioc_type, value)
        if ioc:
            hits = int(ioc.get('hits', 0)) + 1
            self.redis.client.hset(f"ioc:{ioc_type}:{value}", 'hits', hits)
            self.redis.client.hset(f"ioc:{ioc_type}:{value}", 'last_seen', datetime.now().isoformat())
    
    def _check_matches(self, value: str):
        """Check if IOC matches any existing alerts"""
        alerts = self.redis.get_recent_alerts(500)
        
        for alert in alerts:
            if value in alert.get('src_ip', '') or value in alert.get('dst_ip', ''):
                self.update_ioc_hit('ip', value)
    
    def import_from_threat_intel(self):
        """Import IOCs from external threat intelligence feeds"""
        # This would integrate with AlienVault OTX, MISP, etc.
        pass
    
    def get_ioc_statistics(self) -> Dict:
        """Get IOC statistics"""
        stats = {
            'total_iocs': 0,
            'by_type': {},
            'by_source': {},
            'high_confidence': 0
        }
        
        for ioc_type in self.IOC_TYPES:
            values = self.redis.client.smembers(f"ioc:type:{ioc_type}")
            count = len(values)
            stats['by_type'][ioc_type] = count
            stats['total_iocs'] += count
        
        return stats