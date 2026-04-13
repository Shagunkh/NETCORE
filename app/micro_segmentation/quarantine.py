"""
Automatic device quarantine management
"""
import json
from typing import Dict, List, Optional
from datetime import datetime, timedelta

class QuarantineManager:
    def __init__(self, redis_client, segment_manager):
        self.redis = redis_client
        self.segment_manager = segment_manager
        self.quarantine_zones = {}
        
        # Load active quarantines natively from Redis into memory state
        try:
            stored = self.redis.client.get("quarantine_zones")
            if stored:
                self.quarantine_zones = json.loads(stored)
        except Exception as e:
            print(f"   ⚠️ Could not load active quarantines from Redis: {e}")
    
    def quarantine_device(self, ip: str, reason: str, 
                          duration_hours: int = 24) -> Dict:
        """Quarantine a device"""
        # Check if already quarantined
        existing = self.get_quarantine_status(ip)
        if existing:
            return existing
        
        # Create quarantine segment
        segment = self.segment_manager.isolate_device(ip, reason)
        
        quarantine_record = {
            'ip': ip,
            'reason': reason,
            'segment_id': segment['id'],
            'quarantined_at': datetime.now().isoformat(),
            'expires_at': (datetime.now() + timedelta(hours=duration_hours)).isoformat(),
            'duration_hours': duration_hours,
            'active': True
        }
        
        # Store in quarantine zone
        self.quarantine_zones[ip] = quarantine_record
        self._save_quarantine_zones()
        
        # Schedule release
        self._schedule_release(ip, duration_hours)
        
        # Log event
        self.redis.client.lpush('quarantine_events', json.dumps({
            'event': 'quarantine',
            'ip': ip,
            'reason': reason,
            'timestamp': datetime.now().isoformat()
        }))
        
        return quarantine_record
    
    def release_device(self, ip: str, reason: str = "Manual release") -> bool:
        """Release device from quarantine"""
        if ip in self.quarantine_zones:
            quarantine = self.quarantine_zones[ip]
            
            # Remove micro-segment
            self.segment_manager.remove_segment(quarantine['segment_id'])
            
            # Remove from quarantine
            del self.quarantine_zones[ip]
            self._save_quarantine_zones()
            
            # Log release
            self.redis.client.lpush('quarantine_events', json.dumps({
                'event': 'release',
                'ip': ip,
                'reason': reason,
                'timestamp': datetime.now().isoformat()
            }))
            
            return True
        
        return False
    
    def _schedule_release(self, ip: str, duration_hours: int):
        """Schedule automatic release"""
        import threading
        seconds = duration_hours * 3600
        threading.Timer(seconds, self.release_device, args=[ip, "Auto-release"]).start()
    
    def _save_quarantine_zones(self):
        """Save quarantine zones to Redis"""
        self.redis.client.setex("quarantine_zones", 86400, json.dumps(self.quarantine_zones))
    
    def get_quarantine_status(self, ip: str) -> Optional[Dict]:
        """Get quarantine status for IP"""
        return self.quarantine_zones.get(ip)
    
    def get_active_quarantines(self) -> List[Dict]:
        """Get all active quarantines"""
        return list(self.quarantine_zones.values())
    
    def get_quarantine_stats(self) -> Dict:
        """Get quarantine statistics"""
        return {
            'active_quarantines': len(self.quarantine_zones),
            'total_quarantined': self.redis.get_stat('total_quarantined'),
            'released': self.redis.get_stat('released_from_quarantine')
        }