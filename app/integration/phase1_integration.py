"""
Phase 1 Integration: Zero-Trust, Micro-Segmentation, and DLP
Integrates all Phase 1 security features with existing NIDS
"""
import json
from datetime import datetime
from typing import Dict, Optional

class Phase1Integration:
    def __init__(self, redis_client):
        """Initialize all Phase 1 components"""
        self.redis = redis_client
        self.components_loaded = False
        
        print("   🚀 Initializing Phase 1 components...")
        
        try:
            from app.zero_trust import ZeroTrustEngine, DeviceFingerprinter, TrustScorer, DHCPFingerprinter
            from app.micro_segmentation import SegmentManager, SecureChannel, QuarantineManager
            from app.dlp import ContentInspector, EntropyAnalyzer, LeakPrevention
            
            self.zero_trust = ZeroTrustEngine(redis_client)
            self.device_fingerprinter = DeviceFingerprinter(redis_client)
            self.trust_scorer = TrustScorer(redis_client)
            self.segment_manager = SegmentManager(redis_client)
            self.secure_channel = SecureChannel(redis_client, self.segment_manager)
            self.quarantine_manager = QuarantineManager(redis_client, self.segment_manager)
            self.content_inspector = ContentInspector(redis_client)
            self.entropy_analyzer = EntropyAnalyzer(redis_client)
            self.leak_prevention = LeakPrevention(redis_client, self.quarantine_manager)

            # ── DHCP Fingerprinting — starts a passive background sniffer ──
            self.dhcp_fingerprinter = DHCPFingerprinter(redis_client)
            self.dhcp_fingerprinter.start()
            
            self.components_loaded = True
            print("   ✅ All Phase 1 components initialized successfully")
            
        except Exception as e:
            print(f"   ⚠️ Initialization error: {e}")
            import traceback
            traceback.print_exc()
            self._create_dummy_implementations()
    
    def _create_dummy_implementations(self):
        """Create dummy implementations for fallback"""
        class Dummy:
            def __init__(self, *args, **kwargs):
                pass
            def __getattr__(self, name):
                return lambda *args, **kwargs: {}
        
        self.zero_trust = Dummy()
        self.device_fingerprinter = Dummy()
        self.trust_scorer = Dummy()
        self.segment_manager = Dummy()
        self.secure_channel = Dummy()
        self.quarantine_manager = Dummy()
        self.content_inspector = Dummy()
        self.entropy_analyzer = Dummy()
        self.leak_prevention = Dummy()
        self.components_loaded = False
    
    def process_packet_enhanced(self, packet: Dict) -> Dict:
        """Enhanced packet processing with Phase 1 features"""
        src_ip = packet.get('src_ip')
        dst_ip = packet.get('dst_ip')
        
        result = {
            'original_detection': None,
            'zero_trust': {},
            'dlp': {},
            'micro_segmentation': {},
            'actions': [],
            'allowed': True,
            'reason': 'Phase 1 not fully loaded'
        }
        
        if not self.components_loaded:
            return result
        
        try:
            # 1. Zero-Trust Enforcement
            if hasattr(self.zero_trust, 'enforce_access'):
                trust_result = self.zero_trust.enforce_access(src_ip, dst_ip)
                result['zero_trust'] = trust_result
                
                # Store violation in Redis
                if not trust_result.get('allowed', True):
                    self._store_zero_trust_violation(src_ip, dst_ip, trust_result)
                    result['allowed'] = False
                    result['actions'].extend(trust_result.get('actions', []))
                    result['reason'] = trust_result.get('reason', 'Zero-trust violation')
                    return result
            
            # 2. DLP Inspection
            if hasattr(self.leak_prevention, 'inspect_and_block'):
                dlp_result = self.leak_prevention.inspect_and_block(packet)
                result['dlp'] = dlp_result
                
                # Store DLP event in Redis
                if dlp_result.get('blocked', False):
                    self._store_dlp_event(packet, dlp_result)
                    result['allowed'] = False
                    result['actions'].append('blocked_by_dlp')
                    result['reason'] = 'Data leak prevention block'
                    return result
                elif dlp_result.get('content_inspection', {}).get('has_sensitive_data', False):
                    self._store_dlp_detection(packet, dlp_result)
            
            # 3. Check quarantine
            if hasattr(self.quarantine_manager, 'get_quarantine_status'):
                quarantine_status = self.quarantine_manager.get_quarantine_status(src_ip)
                if quarantine_status and quarantine_status.get('active', False):
                    result['allowed'] = False
                    result['actions'].append('device_quarantined')
                    result['quarantine_info'] = quarantine_status
                    result['reason'] = 'Device in quarantine'
                    return result
            
            result['actions'].append('allowed')
            result['reason'] = 'Access granted'
            
            # Always update stats even for allowed traffic
            self._update_stats(src_ip, 'allowed')
            
        except Exception as e:
            print(f"⚠️ Phase 1 processing error: {e}")
            result['allowed'] = True
            result['error'] = str(e)
        
        return result
    
    def _store_zero_trust_violation(self, src_ip: str, dst_ip: str, result: Dict):
        """Store zero-trust violation in Redis"""
        try:
            violation = {
                'timestamp': datetime.now().isoformat(),
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'reason': result.get('reason', 'Unknown'),
                'type': 'zero_trust_violation',
                'trust_score': result.get('trust_score', 0)
            }
            
            # Store in list
            self.redis.client.lpush('zero_trust_violations', json.dumps(violation))
            self.redis.client.ltrim('zero_trust_violations', 0, 999)
            
            # Increment counter
            self.redis.increment_stat('zero_trust_violations')
            
            print(f"   📝 Stored zero-trust violation: {src_ip} -> {dst_ip}")
        except Exception as e:
            print(f"   ⚠️ Failed to store violation: {e}")
    
    def _store_dlp_event(self, packet: Dict, result: Dict):
        """Store DLP block event in Redis"""
        try:
            event = {
                'timestamp': datetime.now().isoformat(),
                'src_ip': packet.get('src_ip'),
                'dst_ip': packet.get('dst_ip'),
                'dst_port': packet.get('dst_port'),
                'payload': packet.get('payload', '')[:100],
                'reasons': result.get('reasons', []),
                'risk_score': result.get('content_inspection', {}).get('risk_score', 0),
                'type': 'dlp_block',
                'action': 'blocked'
            }
            
            # Store in list
            self.redis.client.lpush('dlp_blocks', json.dumps(event))
            self.redis.client.ltrim('dlp_blocks', 0, 999)
            
            # Increment counters
            self.redis.increment_stat('dlp_blocks')
            if result.get('content_inspection', {}).get('has_sensitive_data'):
                self.redis.increment_stat('dlp_sensitive_blocks')
            
            print(f"   📝 Stored DLP block: {packet.get('src_ip')} -> {packet.get('dst_ip')}")
        except Exception as e:
            print(f"   ⚠️ Failed to store DLP event: {e}")
    
    def _store_dlp_detection(self, packet: Dict, result: Dict):
        """Store DLP detection (non-blocked) in Redis"""
        try:
            detection = {
                'timestamp': datetime.now().isoformat(),
                'src_ip': packet.get('src_ip'),
                'dst_ip': packet.get('dst_ip'),
                'payload': packet.get('payload', '')[:100],
                'risk_score': result.get('content_inspection', {}).get('risk_score', 0),
                'type': 'dlp_detection',
                'action': 'logged'
            }
            
            self.redis.client.lpush('dlp_detections', json.dumps(detection))
            self.redis.client.ltrim('dlp_detections', 0, 999)
            self.redis.increment_stat('dlp_detections')
        except Exception as e:
            pass
    
    def _update_stats(self, ip: str, action: str):
        """Update statistics in Redis"""
        try:
            # Update trust score
            current_trust = self.trust_scorer.get_trust_status(ip)
            if current_trust:
                self.redis.client.setex(f"trust_score:{ip}", 86400, json.dumps(current_trust))
        except Exception as e:
            pass
    
    def integrate_with_existing_detection(self, flow: Dict, detection_result: Dict) -> Dict:
        """Integrate Phase 1 features with existing detection results"""
        if not self.components_loaded:
            return detection_result
        
        src_ip = flow.get('src_ip')
        
        try:
            # Update trust score with NIDS anomaly score
            anomaly_score = detection_result.get('anomaly_score', 0)
            if anomaly_score > 0.5 and hasattr(self.trust_scorer, 'get_trust_status'):
                current_trust = self.trust_scorer.get_trust_status(src_ip)
                if current_trust:
                    reduced_score = current_trust.get('score', 0.5) * (1 - (anomaly_score * 0.5))
                    
                    trust_data = {
                        'score': reduced_score,
                        'reason': f'NIDS anomaly score: {anomaly_score}',
                        'timestamp': datetime.now().isoformat(),
                        'anomaly_score': anomaly_score,
                        'level': self._get_trust_level(reduced_score)
                    }
                    self.redis.client.setex(f"trust_score:{src_ip}", 86400, json.dumps(trust_data))
                    
                    if reduced_score < 0.3 and hasattr(self.quarantine_manager, 'quarantine_device'):
                        self.quarantine_manager.quarantine_device(
                            src_ip, 
                            f"High anomaly score: {anomaly_score}",
                            duration_hours=24
                        )
                        detection_result['quarantined'] = True
                        detection_result['quarantine_reason'] = 'High anomaly score'
            
            # Add trust score
            if hasattr(self.trust_scorer, 'get_trust_status'):
                trust_status = self.trust_scorer.get_trust_status(src_ip)
                if trust_status:
                    detection_result['trust_score'] = trust_status.get('score', 0.5)
                    detection_result['trust_level'] = trust_status.get('level', 'UNKNOWN')
            
        except Exception as e:
            print(f"⚠️ Phase 1 integration error: {e}")
        
        return detection_result
    
    def _get_trust_level(self, score: float) -> str:
        """Get trust level from score"""
        if score >= 0.85:
            return 'CRITICAL'
        elif score >= 0.70:
            return 'HIGH'
        elif score >= 0.50:
            return 'MEDIUM'
        elif score >= 0.30:
            return 'LOW'
        else:
            return 'UNTRUSTED'
    
    def get_phase1_status(self) -> Dict:
        """Get overall Phase 1 status"""
        try:
            # Get counts from Redis
            violations_count = self.redis.get_stat('zero_trust_violations') or 0
            dlp_count = self.redis.get_stat('dlp_blocks') or 0
            dlp_detections = self.redis.get_stat('dlp_detections') or 0
            
            # Get quarantine count
            quarantined = []
            if hasattr(self.quarantine_manager, 'get_active_quarantines'):
                quarantined = self.quarantine_manager.get_active_quarantines()
            
            # Get trust stats
            trust_stats = {}
            if hasattr(self.zero_trust, 'get_trust_statistics'):
                trust_stats = self.zero_trust.get_trust_statistics()
            
            # Get active trust scores count
            trust_keys = self.redis.client.keys("trust_score:*")
            
            return {
                'active': True,
                'zero_trust': {
                    'policies_loaded': len(getattr(self.zero_trust, 'policies', {})),
                    'recent_violations': violations_count
                },
                'micro_segmentation': {
                    'active_segments': len(getattr(self.segment_manager, 'segments', {})),
                    'active_channels': len(getattr(self.secure_channel, 'active_channels', {})),
                    'quarantined_devices': len(quarantined)
                },
                'dlp': {
                    'total_blocks': dlp_count,
                    'detections': dlp_detections,
                    'sensitive_data_blocks': self.redis.get_stat('dlp_sensitive_blocks') or 0
                },
                'trust_scores': {
                    'active_count': len(trust_keys),
                    'average_score': trust_stats.get('average_trust_score', 0)
                }
            }
        except Exception as e:
            print(f"⚠️ Error getting Phase 1 status: {e}")
            return {
                'active': True,
                'zero_trust': {'policies_loaded': 0, 'recent_violations': 0},
                'micro_segmentation': {'active_segments': 0, 'active_channels': 0, 'quarantined_devices': 0},
                'dlp': {'total_blocks': 0, 'detections': 0, 'sensitive_data_blocks': 0},
                'trust_scores': {'active_count': 0, 'average_score': 0}
            }