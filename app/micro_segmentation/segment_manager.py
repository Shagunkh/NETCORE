"""
Dynamic network segmentation
"""
import json
import uuid
import subprocess
import platform
from typing import Dict, List, Optional
from datetime import datetime, timedelta

class SegmentManager:
    def __init__(self, redis_client):
        self.redis = redis_client
        self.segments = {}
        self._load_segments()
    
    def _load_segments(self):
        """Load active segments from Redis"""
        segments_data = self.redis.client.get("micro_segments")
        if segments_data:
            self.segments = json.loads(segments_data)
    
    def _save_segments(self):
        """Save segments to Redis"""
        self.redis.client.setex("micro_segments", 86400, json.dumps(self.segments))
    
    def create_segment(self, name: str, ips: List[str], policy: Dict) -> Dict:
        """Create a micro-segment"""
        segment_id = str(uuid.uuid4())[:8]
        
        segment = {
            'id': segment_id,
            'name': name,
            'ips': ips,
            'policy': policy,
            'created': datetime.now().isoformat(),
            'active': True,
            'rules': self._generate_firewall_rules(ips, policy)
        }
        
        self.segments[segment_id] = segment
        self._save_segments()
        
        # Apply firewall rules
        self._apply_firewall_rules(segment)
        
        return segment
    
    def _generate_firewall_rules(self, ips: List[str], policy: Dict) -> List[Dict]:
        """Generate firewall rules for segment"""
        rules = []
        
        # Allow intra-segment communication
        for ip in ips:
            rules.append({
                'action': 'ALLOW',
                'source': ip,
                'destination': ips,
                'ports': policy.get('allowed_ports', ['*']),
                'direction': 'inbound'
            })
        
        # Apply isolation policy
        if policy.get('isolated', False):
            for ip in ips:
                rules.append({
                    'action': 'BLOCK',
                    'source': ip,
                    'destination': ['0.0.0.0/0'],
                    'ports': ['*'],
                    'direction': 'outbound'
                })
        
        # Allow internet access if permitted
        if policy.get('allow_internet', True):
            for ip in ips:
                rules.append({
                    'action': 'ALLOW',
                    'source': ip,
                    'destination': ['0.0.0.0/0'],
                    'ports': policy.get('internet_ports', ['80', '443']),
                    'direction': 'outbound'
                })
        
        return rules
    
    def _apply_firewall_rules(self, segment: Dict):
        """Apply firewall rules using platform-specific commands"""
        # Windows Firewall
        if platform.system() == 'Windows':
            for rule in segment['rules']:
                self._apply_windows_rule(rule)
        # Linux iptables
        elif platform.system() == 'Linux':
            self._apply_iptables_rules(segment['rules'])
    
    def _apply_windows_rule(self, rule: Dict):
        """Apply Windows Firewall rule"""
        try:
            rule_name = f"Segment_{rule['source']}_{rule['direction']}"
            
            # Check if rule exists
            check_cmd = f'netsh advfirewall firewall show rule name="{rule_name}"'
            result = subprocess.run(check_cmd, shell=True, capture_output=True, text=True)
            
            if "No rules match" in result.stdout:
                # Create rule
                if rule['action'] == 'ALLOW':
                    action = 'allow'
                else:
                    action = 'block'
                
                cmd = f'netsh advfirewall firewall add rule name="{rule_name}" ' \
                      f'dir={rule["direction"]} action={action} ' \
                      f'remoteip={rule["destination"]} localip={rule["source"]}'
                
                if rule['ports'] != ['*']:
                    ports = ','.join(rule['ports'])
                    cmd += f' protocol=TCP localport={ports}'
                
                subprocess.run(cmd, shell=True, capture_output=True)
        except Exception as e:
            print(f"Failed to apply Windows rule: {e}")
    
    def _apply_iptables_rules(self, rules: List[Dict]):
        """Apply iptables rules"""
        # Implementation for Linux systems
        pass
    
    def remove_segment(self, segment_id: str):
        """Remove micro-segment"""
        if segment_id in self.segments:
            segment = self.segments[segment_id]
            
            # Remove firewall rules
            self._remove_firewall_rules(segment)
            
            del self.segments[segment_id]
            self._save_segments()
    
    def _remove_firewall_rules(self, segment: Dict):
        """Remove firewall rules for segment"""
        for rule in segment['rules']:
            rule_name = f"Segment_{rule['source']}_{rule['direction']}"
            subprocess.run(f'netsh advfirewall firewall delete rule name="{rule_name}"', 
                          shell=True, capture_output=True)
    
    def get_segment_status(self, ip: str) -> Optional[Dict]:
        """Get segment status for IP"""
        for segment_id, segment in self.segments.items():
            if ip in segment['ips']:
                return {
                    'segment_id': segment_id,
                    'segment_name': segment['name'],
                    'isolated': segment['policy'].get('isolated', False),
                    'rules': len(segment['rules'])
                }
        return None
    
    def isolate_device(self, ip: str, reason: str) -> Dict:
        """Immediately isolate a device"""
        segment = self.create_segment(
            name=f"Isolation_{ip}",
            ips=[ip],
            policy={
                'isolated': True,
                'allow_internet': False,
                'allow_intra_segment': False,
                'allowed_ports': []
            }
        )
        
        # Store isolation reason
        isolation_key = f"isolated:{ip}"
        self.redis.client.setex(isolation_key, 3600, json.dumps({
            'ip': ip,
            'reason': reason,
            'segment_id': segment['id'],
            'timestamp': datetime.now().isoformat()
        }))
        
        return segment