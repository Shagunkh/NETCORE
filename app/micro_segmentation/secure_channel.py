"""
Temporary secure channels between devices
"""
import json
import uuid
from typing import Dict, List
from datetime import datetime, timedelta

class SecureChannel:
    def __init__(self, redis_client, segment_manager):
        self.redis = redis_client
        self.segment_manager = segment_manager
        self.active_channels = {}
    
    def create_channel(self, source: str, destination: str, 
                       ttl_seconds: int = 300) -> Dict:
        """Create temporary secure channel between devices"""
        channel_id = str(uuid.uuid4())[:8]
        
        # Create micro-segment for this channel
        segment = self.segment_manager.create_segment(
            name=f"Channel_{channel_id}",
            ips=[source, destination],
            policy={
                'isolated': False,
                'allow_internet': False,
                'allow_intra_segment': True,
                'allowed_ports': ['*']
            }
        )
        
        channel = {
            'id': channel_id,
            'source': source,
            'destination': destination,
            'segment_id': segment['id'],
            'created': datetime.now().isoformat(),
            'expires': (datetime.now() + timedelta(seconds=ttl_seconds)).isoformat(),
            'ttl': ttl_seconds,
            'active': True
        }
        
        self.active_channels[channel_id] = channel
        self._save_channels()
        
        # Schedule auto-teardown
        self._schedule_teardown(channel_id, ttl_seconds)
        
        return channel
    
    def _schedule_teardown(self, channel_id: str, ttl_seconds: int):
        """Schedule channel teardown"""
        # In production, use async task queue like Celery
        # For now, store expiration
        import threading
        threading.Timer(ttl_seconds, self.teardown_channel, args=[channel_id]).start()
    
    def teardown_channel(self, channel_id: str):
        """Tear down secure channel"""
        if channel_id in self.active_channels:
            channel = self.active_channels[channel_id]
            self.segment_manager.remove_segment(channel['segment_id'])
            del self.active_channels[channel_id]
            self._save_channels()
            
            # Log channel teardown
            self.redis.client.lpush('channel_events', json.dumps({
                'event': 'teardown',
                'channel_id': channel_id,
                'timestamp': datetime.now().isoformat()
            }))
    
    def extend_channel(self, channel_id: str, extra_seconds: int = 300) -> bool:
        """Extend channel lifetime"""
        if channel_id in self.active_channels:
            channel = self.active_channels[channel_id]
            new_expires = datetime.fromisoformat(channel['expires']) + timedelta(seconds=extra_seconds)
            channel['expires'] = new_expires.isoformat()
            channel['ttl'] += extra_seconds
            self._save_channels()
            return True
        return False
    
    def _save_channels(self):
        """Save channels to Redis"""
        self.redis.client.setex("secure_channels", 3600, json.dumps(self.active_channels))
    
    def get_active_channels(self, ip: str) -> List[Dict]:
        """Get channels involving IP"""
        channels = []
        for channel in self.active_channels.values():
            if ip in [channel['source'], channel['destination']]:
                channels.append(channel)
        return channels
    
    def get_channel_stats(self) -> Dict:
        """Get channel statistics"""
        return {
            'active_channels': len(self.active_channels),
            'total_created': self.redis.get_stat('channels_created'),
            'avg_lifetime': self._calculate_avg_lifetime()
        }
    
    def _calculate_avg_lifetime(self) -> float:
        """Calculate average channel lifetime"""
        # Implementation depends on stored metrics
        return 0.0