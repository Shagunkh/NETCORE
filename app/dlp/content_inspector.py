# app/dlp/content_inspector.py
"""
Deep packet inspection for sensitive data
"""
import re
import json
from typing import Dict, List
import hashlib
from datetime import datetime

class ContentInspector:
    def __init__(self, redis_client):
        self.redis = redis_client
        self.sensitive_patterns = self._load_patterns()
        self.data_classification = {}
    
    def _load_patterns(self) -> Dict:
        """Load sensitive data patterns"""
        return {
            'credit_card': {
                'pattern': r'\b(?:\d[ -]*?){13,16}\b',
                'confidence': 0.9,
                'type': 'PCI',
                'severity': 'CRITICAL'
            },
            'ssn': {
                'pattern': r'\b\d{3}-\d{2}-\d{4}\b',
                'confidence': 0.95,
                'type': 'PII',
                'severity': 'CRITICAL'
            },
            'email': {
                'pattern': r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
                'confidence': 0.7,
                'type': 'PII',
                'severity': 'HIGH'
            },
            'api_key': {
                'pattern': r'\b(?:api[_-]?key|apikey|token)[=:]\s*[A-Za-z0-9]{32,}\b',
                'confidence': 0.85,
                'type': 'SECRET',
                'severity': 'CRITICAL'
            },
            'password': {
                'pattern': r'\b(?:password|passwd|pwd)[=:]\s*\S+\b',
                'confidence': 0.8,
                'type': 'CREDENTIAL',
                'severity': 'CRITICAL'
            },
            'aws_key': {
                'pattern': r'\bAKIA[0-9A-Z]{16}\b',
                'confidence': 0.95,
                'type': 'SECRET',
                'severity': 'CRITICAL'
            }
        }
    
    def inspect_packet(self, packet: Dict) -> Dict:
        """Inspect packet for sensitive data"""
        findings = []
        
        # Check payload if exists
        payload = packet.get('payload', '')
        if payload:
            if isinstance(payload, bytes):
                try:
                    payload = payload.decode('utf-8', errors='ignore')
                except:
                    payload = str(payload)
            
            findings.extend(self._scan_text(payload, packet))
        
        # Check headers
        headers = packet.get('headers', {})
        for key, value in headers.items():
            if value:
                findings.extend(self._scan_text(f"{key}: {value}", packet))
        
        # Check DNS queries
        if packet.get('dns_query'):
            findings.extend(self._scan_text(packet['dns_query'], packet))
        
        # Check HTTP data
        if packet.get('http_data'):
            findings.extend(self._scan_text(packet['http_data'], packet))
        
        # Calculate risk score
        risk_score = self._calculate_risk_score(findings)
        
        return {
            'has_sensitive_data': len(findings) > 0,
            'findings': findings,
            'risk_score': risk_score,
            'risk_level': self._get_risk_level(risk_score),
            'block_recommended': risk_score > 0.7
        }
    
    def _scan_text(self, text: str, packet: Dict) -> List[Dict]:
        """Scan text for sensitive patterns"""
        findings = []
        
        for pattern_name, pattern_info in self.sensitive_patterns.items():
            try:
                matches = re.findall(pattern_info['pattern'], text, re.IGNORECASE)
                
                for match in matches:
                    # Sanitize match for logging
                    sanitized = self._sanitize_sensitive_data(match, pattern_name)
                    
                    findings.append({
                        'type': pattern_info['type'],
                        'pattern': pattern_name,
                        'matched': sanitized,
                        'confidence': pattern_info['confidence'],
                        'severity': pattern_info['severity'],
                        'location': packet.get('src_ip', 'unknown'),
                        'timestamp': datetime.now().isoformat()
                    })
                    
                    # Increment stats
                    if self.redis:
                        self.redis.increment_stat(f'dlp_detected_{pattern_name}')
            except Exception as e:
                print(f"⚠️ Pattern scan error for {pattern_name}: {e}")
        
        return findings
    
    def _sanitize_sensitive_data(self, data: str, pattern_type: str) -> str:
        """Sanitize sensitive data for logging"""
        if pattern_type == 'credit_card':
            return data[:4] + '****' + data[-4:] if len(data) > 8 else '****'
        elif pattern_type == 'ssn':
            return '***-**-****'
        elif pattern_type in ['api_key', 'aws_key']:
            return data[:6] + '...' + data[-4:] if len(data) > 10 else '***'
        elif pattern_type == 'password':
            return '******'
        return data
    
    def _calculate_risk_score(self, findings: List[Dict]) -> float:
        """Calculate overall risk score"""
        if not findings:
            return 0.0
        
        score = 0.0
        for finding in findings:
            # Base score from confidence
            score += finding.get('confidence', 0.5)
            
            # Additional weight based on severity
            severity = finding.get('severity', 'MEDIUM')
            if severity == 'CRITICAL':
                score += 0.2
            elif severity == 'HIGH':
                score += 0.1
        
        # Normalize
        score = min(1.0, score / len(findings))
        
        # Multiple findings increase risk
        if len(findings) > 3:
            score = min(1.0, score * 1.3)
        
        return score
    
    def _get_risk_level(self, score: float) -> str:
        """Get human-readable risk level"""
        if score >= 0.8:
            return 'CRITICAL'
        elif score >= 0.6:
            return 'HIGH'
        elif score >= 0.3:
            return 'MEDIUM'
        elif score >= 0.1:
            return 'LOW'
        return 'INFO'