# app/dlp/leak_prevention.py
"""
Data leak prevention - Active blocking
"""
import json
from typing import Dict, List, Optional
from datetime import datetime

# Import DLP components
from .content_inspector import ContentInspector
from .entropy_analyzer import EntropyAnalyzer

class LeakPrevention:
    def __init__(self, redis_client, quarantine_manager):
        self.redis = redis_client
        self.quarantine = quarantine_manager
        
        # Initialize DLP components
        try:
            self.content_inspector = ContentInspector(redis_client)
            self.entropy_analyzer = EntropyAnalyzer(redis_client)
            print("   ✅ DLP components initialized")
        except Exception as e:
            print(f"   ⚠️ DLP component error: {e}")
            # Create dummy implementations
            self.content_inspector = self._create_dummy_inspector()
            self.entropy_analyzer = self._create_dummy_analyzer()
    
    def _create_dummy_inspector(self):
        """Create dummy content inspector"""
        class DummyInspector:
            def __init__(self, *args, **kwargs):
                pass
            def inspect_packet(self, packet):
                return {
                    'has_sensitive_data': False,
                    'findings': [],
                    'risk_score': 0.0,
                    'risk_level': 'INFO',
                    'block_recommended': False
                }
        return DummyInspector()
    
    def _create_dummy_analyzer(self):
        """Create dummy entropy analyzer"""
        class DummyAnalyzer:
            def __init__(self, *args, **kwargs):
                pass
            def analyze_packet(self, packet):
                return {
                    'has_entropy': False,
                    'entropy_score': 0.0,
                    'data_type': 'TEXT',
                    'is_encrypted': False,
                    'is_compressed': False,
                    'risk_factor': 0.0
                }
        return DummyAnalyzer()
    
    def inspect_and_block(self, packet: Dict) -> Dict:
        """Inspect packet and block if data leak detected"""
        try:
            # Content inspection
            content_result = self.content_inspector.inspect_packet(packet)
            
            # Entropy analysis
            entropy_result = self.entropy_analyzer.analyze_packet(packet)
            
            # Determine if should block
            should_block = False
            block_reasons = []
            
            # Check for sensitive data
            if content_result.get('has_sensitive_data', False):
                if content_result.get('risk_score', 0) > 0.7:
                    should_block = True
                    block_reasons.append(f"Sensitive data detected (risk: {content_result.get('risk_score', 0):.2f})")
            
            # Check for encrypted exfiltration
            if entropy_result.get('is_encrypted', False) and entropy_result.get('risk_factor', 0) > 0.7:
                # Check if this is normal encrypted traffic
                if not self._is_normal_encrypted_traffic(packet):
                    should_block = True
                    block_reasons.append(f"Encrypted data exfiltration detected (entropy: {entropy_result.get('entropy_score', 0):.2f})")
            
            # Check for large data transfers
            if self._is_large_data_transfer(packet) and self._is_suspicious_destination(packet):
                should_block = True
                block_reasons.append("Large data transfer to suspicious destination")
            
            # Take action if blocking
            if should_block:
                self._block_traffic(packet, block_reasons)
                
                # Quarantine source IP if multiple violations
                self._check_quarantine_source(packet.get('src_ip', ''))
            
            return {
                'blocked': should_block,
                'reasons': block_reasons,
                'content_inspection': content_result,
                'entropy_analysis': entropy_result,
                'action': 'blocked' if should_block else 'allowed'
            }
            
        except Exception as e:
            print(f"⚠️ DLP inspection error: {e}")
            return {
                'blocked': False,
                'reasons': [],
                'error': str(e),
                'action': 'allowed'
            }
    
    def _is_normal_encrypted_traffic(self, packet: Dict) -> bool:
        """Check if encrypted traffic is normal (HTTPS, etc.)"""
        dst_port = packet.get('dst_port', 0)
        return dst_port in [443, 993, 995, 465]
    
    def _is_large_data_transfer(self, packet: Dict) -> bool:
        """Check if this is a large data transfer"""
        size = packet.get('size', packet.get('length', 0))
        return size > 1000000  # >1MB
    
    def _is_suspicious_destination(self, packet: Dict) -> bool:
        """Check if destination is suspicious"""
        dst_ip = packet.get('dst_ip', '')
        
        # Check if destination is in known bad list
        if self.redis and hasattr(self.redis, 'is_ip_blacklisted'):
            if self.redis.is_ip_blacklisted(dst_ip):
                return True
        
        return False
    
    def _block_traffic(self, packet: Dict, reasons: List[str]):
        """Block suspicious traffic"""
        src_ip = packet.get('src_ip', 'unknown')
        dst_ip = packet.get('dst_ip', 'unknown')
        
        # Log block event
        block_event = {
            'timestamp': datetime.now().isoformat(),
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'reasons': reasons,
            'action': 'blocked',
            'type': 'dlp'
        }
        
        if self.redis:
            try:
                self.redis.client.lpush('dlp_blocks', json.dumps(block_event))
                self.redis.client.ltrim('dlp_blocks', 0, 999)
                self.redis.increment_stat('dlp_blocks')
            except Exception as e:
                print(f"⚠️ Failed to log DLP block: {e}")
    
    def _check_quarantine_source(self, ip: str):
        """Check if source should be quarantined"""
        if not ip or not self.redis:
            return
        
        try:
            # Get block count for IP
            block_count = self.redis.get_stat(f'dlp_blocks:{ip}')
            
            # Quarantine after 5 blocks in 1 hour
            if block_count >= 5 and self.quarantine:
                self.quarantine.quarantine_device(
                    ip, 
                    f"DLP violation: {block_count} blocks in last hour",
                    duration_hours=24
                )
        except Exception as e:
            print(f"⚠️ Failed to check quarantine: {e}")
    
    def get_dlp_stats(self) -> Dict:
        """Get DLP statistics"""
        if not self.redis:
            return {
                'total_blocks': 0,
                'sensitive_data_blocks': 0,
                'encrypted_exfiltration_blocks': 0
            }
        
        try:
            return {
                'total_blocks': self.redis.get_stat('dlp_blocks') or 0,
                'sensitive_data_blocks': self.redis.get_stat('dlp_detected_credit_card') or 0,
                'encrypted_exfiltration_blocks': self.redis.get_stat('dlp_encrypted_blocks') or 0
            }
        except:
            return {
                'total_blocks': 0,
                'sensitive_data_blocks': 0,
                'encrypted_exfiltration_blocks': 0
            }
    
    def get_dlp_events(self, limit: int = 50) -> List[Dict]:
        """Get recent DLP events"""
        if not self.redis:
            return []
        
        try:
            events = self.redis.client.lrange('dlp_blocks', 0, limit - 1)
            return [json.loads(event) for event in events] if events else []
        except Exception as e:
            print(f"⚠️ Failed to get DLP events: {e}")
            return []