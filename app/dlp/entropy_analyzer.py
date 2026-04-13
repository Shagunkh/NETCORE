"""
Entropy analysis for encrypted/compressed data detection
"""
import math
import numpy as np
from typing import Dict, Tuple

class EntropyAnalyzer:
    def __init__(self, redis_client):
        self.redis = redis_client
        self.entropy_thresholds = {
            'text': 0.6,
            'compressed': 0.85,
            'encrypted': 0.95
        }
    
    def calculate_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy of data"""
        if not data:
            return 0.0
        
        # Count byte frequencies
        byte_counts = {}
        for byte in data:
            byte_counts[byte] = byte_counts.get(byte, 0) + 1
        
        # Calculate entropy
        entropy = 0.0
        length = len(data)
        
        for count in byte_counts.values():
            probability = count / length
            entropy -= probability * math.log2(probability)
        
        # Normalize to 0-1 range
        max_entropy = 8.0  # Maximum entropy for bytes
        normalized_entropy = entropy / max_entropy
        
        return normalized_entropy
    
    def analyze_packet(self, packet: Dict) -> Dict:
        """Analyze packet for encrypted/compressed data"""
        payload = packet.get('payload', '')
        if not payload:
            return {
                'has_entropy': False,
                'entropy_score': 0.0,
                'analysis': 'No payload'
            }
        
        # Convert to bytes
        if isinstance(payload, str):
            payload = payload.encode()
        
        entropy = self.calculate_entropy(payload)
        
        # Determine data type
        data_type = self._classify_data_type(entropy)
        
        return {
            'has_entropy': entropy > self.entropy_thresholds['text'],
            'entropy_score': entropy,
            'data_type': data_type,
            'is_encrypted': entropy > self.entropy_thresholds['encrypted'],
            'is_compressed': self.entropy_thresholds['compressed'] < entropy <= self.entropy_thresholds['encrypted'],
            'risk_factor': self._calculate_risk_factor(entropy, packet)
        }
    
    def _classify_data_type(self, entropy: float) -> str:
        """Classify data type based on entropy"""
        if entropy <= self.entropy_thresholds['text']:
            return 'TEXT'
        elif entropy <= self.entropy_thresholds['compressed']:
            return 'COMPRESSED'
        elif entropy <= self.entropy_thresholds['encrypted']:
            return 'ENCRYPTED'
        else:
            return 'HIGH_ENTROPY'
    
    def _calculate_risk_factor(self, entropy: float, packet: Dict) -> float:
        """Calculate risk factor for high entropy data"""
        risk = 0.0
        
        # Base risk from entropy
        if entropy > self.entropy_thresholds['encrypted']:
            risk += 0.8
        elif entropy > self.entropy_thresholds['compressed']:
            risk += 0.5
        
        # Additional factors
        # Large data transfers are riskier
        size = len(packet.get('payload', ''))
        if size > 100000:  # >100KB
            risk += 0.2
        
        # Outbound traffic is riskier
        if self._is_outbound(packet):
            risk += 0.1
        
        # Unusual ports increase risk
        dst_port = packet.get('dst_port', 0)
        if dst_port not in [80, 443, 53, 22]:
            risk += 0.1
        
        return min(1.0, risk)
    
    def _is_outbound(self, packet: Dict) -> bool:
        """Check if traffic is outbound"""
        src_ip = packet.get('src_ip', '')
        private_prefixes = ['10.', '172.16.', '192.168.', '127.']
        
        # Source is private, destination is public
        is_src_private = any(src_ip.startswith(prefix) for prefix in private_prefixes)
        dst_ip = packet.get('dst_ip', '')
        is_dst_private = any(dst_ip.startswith(prefix) for prefix in private_prefixes)
        
        return is_src_private and not is_dst_private
    
    def get_entropy_profile(self, ip: str, hours: int = 24) -> Dict:
        """Get entropy profile for IP"""
        # Get recent packets for IP
        packets = self.redis.client.lrange(f"packets:{ip}", 0, 999)
        
        if not packets:
            return {
                'average_entropy': 0.0,
                'max_entropy': 0.0,
                'encrypted_count': 0,
                'samples': 0
            }
        
        entropies = []
        encrypted_count = 0
        
        for packet_data in packets:
            packet = json.loads(packet_data)
            payload = packet.get('payload', '')
            if payload:
                if isinstance(payload, str):
                    payload = payload.encode()
                entropy = self.calculate_entropy(payload)
                entropies.append(entropy)
                if entropy > self.entropy_thresholds['encrypted']:
                    encrypted_count += 1
        
        if entropies:
            return {
                'average_entropy': np.mean(entropies),
                'max_entropy': np.max(entropies),
                'encrypted_count': encrypted_count,
                'encrypted_percentage': encrypted_count / len(entropies) if entropies else 0,
                'samples': len(entropies)
            }
        
        return {
            'average_entropy': 0.0,
            'max_entropy': 0.0,
            'encrypted_count': 0,
            'samples': 0
        }