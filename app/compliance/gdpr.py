# app/compliance/gdpr.py
"""
GDPR Compliance for Network NIDS
General Data Protection Regulation - EU data privacy compliance
"""
import json
import re
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple

class GDPRCompliance:
    """
    GDPR Compliance Checker
    Monitors network traffic for GDPR violations
    """
    
    # GDPR Articles with descriptions
    ARTICLES = {
        '5': 'Principles relating to processing of personal data',
        '6': 'Lawfulness of processing',
        '7': 'Conditions for consent',
        '12': 'Transparent information, communication and modalities',
        '13': 'Information to be provided where personal data are collected',
        '15': 'Right of access by the data subject',
        '16': 'Right to rectification',
        '17': 'Right to erasure (right to be forgotten)',
        '25': 'Data protection by design and by default',
        '30': 'Records of processing activities',
        '32': 'Security of processing',
        '33': 'Notification of a personal data breach',
        '34': 'Communication of a personal data breach',
        '35': 'Data protection impact assessment'
    }
    
    # PII (Personally Identifiable Information) patterns
    PII_PATTERNS = {
        'email': re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'),
        'phone': re.compile(r'\b(?:\+\d{1,3}[-.]?)?\(?\d{3}\)?[-.]?\d{3}[-.]?\d{4}\b'),
        'ssn': re.compile(r'\b\d{3}-\d{2}-\d{4}\b'),
        'ip_address': re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b'),
        'name': re.compile(r'\b[A-Z][a-z]+ [A-Z][a-z]+\b'),  # Basic name pattern
        'address': re.compile(r'\b\d{1,5}\s+[A-Za-z]+\s+(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd)\b'),
        'passport': re.compile(r'\b[A-Z]{1,2}\d{6,9}\b'),
        'drivers_license': re.compile(r'\b[A-Z]{1,2}\d{6,8}\b'),
        'credit_card': re.compile(r'\b(?:\d[ -]*?){13,16}\b'),
        'bank_account': re.compile(r'\b\d{8,12}\b')
    }
    
    def __init__(self, redis_client, asset_manager):
        """
        Initialize GDPR Compliance Checker
        
        Args:
            redis_client: Redis client instance
            asset_manager: CriticalAssetManager instance
        """
        self.redis = redis_client
        self.asset_manager = asset_manager
        
        # GDPR thresholds
        self.thresholds = {
            'breach_notification_hours': 72,  # Article 33: notify within 72 hours
            'data_retention_days': 30,        # Article 17: right to erasure
            'max_retention_days': 365,        # Maximum data retention
            'pii_detection_threshold': 10,    # Alert after 10 PII detections
            'breach_severity_threshold': 0.7   # Anomaly score to trigger breach
        }
        
        print("   ✅ GDPR Compliance Monitor: Ready")
        print("   ✅ PII Scanner: Active")
        print("   ✅ Data Retention Monitor: Active")
    
    def audit(self) -> Dict:
        """
        Run full GDPR compliance audit
        
        Returns:
            Dict with compliance status and violations
        """
        violations = []
        
        # 1. Article 33 - Check breach notification time
        breach_notification = self._check_breach_notification()
        if breach_notification:
            violations.extend(breach_notification)
        
        # 2. Article 17 - Check data retention
        data_retention = self._check_data_retention()
        if data_retention:
            violations.extend(data_retention)
        
        # 3. Article 32 - Check security of processing
        security = self._check_security_processing()
        if security:
            violations.extend(security)
        
        # 4. Article 30 - Check records of processing
        records = self._check_processing_records()
        if records:
            violations.extend(records)
        
        # 5. Article 5 - Check data minimization
        data_minimization = self._check_data_minimization()
        if data_minimization:
            violations.extend(data_minimization)
        
        # 6. Article 25 - Check data protection by design
        protection_by_design = self._check_protection_by_design()
        if protection_by_design:
            violations.extend(protection_by_design)
        
        # 7. Check PII detection
        pii_detections = self._check_pii_detection()
        if pii_detections:
            violations.extend(pii_detections)
        
        # Calculate metrics
        metrics = self._calculate_metrics()
        
        return {
            'framework': 'GDPR',
            'status': 'COMPLIANT' if len(violations) == 0 else 'NON_COMPLIANT',
            'violations': violations,
            'metrics': metrics,
            'sensitive_assets': self.asset_manager.get_assets_for_compliance('GDPR') if self.asset_manager else [],
            'last_audit': datetime.now().isoformat(),
            'compliance_score': self._calculate_compliance_score(violations, metrics)
        }
    
    def _check_breach_notification(self) -> List[Dict]:
        """
        Check if data breaches were notified within 72 hours
        Article 33: Notification of a personal data breach
        """
        violations = []
        
        # Get high-severity alerts (potential breaches)
        alerts = self.redis.get_recent_alerts(1000)
        delayed_breaches = []
        
        for alert in alerts:
            if alert.get('anomaly_score', 0) > self.thresholds['breach_severity_threshold']:
                breach_time = alert.get('timestamp')
                if breach_time:
                    try:
                        breach_dt = datetime.fromisoformat(breach_time)
                        hours_since = (datetime.now() - breach_dt).total_seconds() / 3600
                        
                        if hours_since > self.thresholds['breach_notification_hours']:
                            delayed_breaches.append({
                                'alert_id': alert.get('id'),
                                'breach_time': breach_time,
                                'hours_delayed': round(hours_since, 2),
                                'severity': alert.get('threat_level'),
                                'src_ip': alert.get('src_ip')
                            })
                    except:
                        pass
        
        if delayed_breaches:
            violations.append({
                'article': '33',
                'severity': 'CRITICAL',
                'title': 'Data Breach Notification Delay',
                'description': f'Found {len(delayed_breaches)} breaches not reported within 72 hours',
                'details': {
                    'delayed_breaches': delayed_breaches[:10],
                    'total_count': len(delayed_breaches),
                    'max_delay_hours': max(b['hours_delayed'] for b in delayed_breaches) if delayed_breaches else 0
                },
                'risk': 'Violation of breach notification requirements',
                'remediation': 'Implement automated breach detection and notification system',
                'fine_estimate': '€20,000,000 or 4% of global annual turnover'
            })
        
        return violations
    
    def _check_data_retention(self) -> List[Dict]:
        """
        Check data retention policies
        Article 17: Right to erasure (right to be forgotten)
        """
        violations = []
        
        # Check old alerts
        alert_keys = self.redis.client.keys("alert:*")
        old_data_count = 0
        oldest_data = None
        
        for key in alert_keys:
            # Check if data older than threshold exists
            ttl = self.redis.client.ttl(key)
            if ttl > 0 and ttl > self.thresholds['data_retention_days'] * 86400:
                old_data_count += 1
                if not oldest_data:
                    oldest_data = {
                        'key': key,
                        'age_days': ttl / 86400
                    }
        
        if old_data_count > 0:
            violations.append({
                'article': '17',
                'severity': 'HIGH',
                'title': 'Excessive Data Retention',
                'description': f'Found {old_data_count} data records older than {self.thresholds["data_retention_days"]} days',
                'details': {
                    'old_records_count': old_data_count,
                    'oldest_record': oldest_data,
                    'retention_threshold_days': self.thresholds['data_retention_days']
                },
                'risk': 'Violation of right to erasure, unnecessary data storage',
                'remediation': 'Implement automated data deletion after retention period',
                'fine_estimate': '€10,000,000'
            })
        
        return violations
    
    def _check_security_processing(self) -> List[Dict]:
        """
        Check security of processing
        Article 32: Security of processing
        """
        violations = []
        
        # Check encryption
        encryption_ratio = self._calculate_encryption_ratio()
        
        if encryption_ratio < 0.8:  # Less than 80% encrypted
            violations.append({
                'article': '32',
                'severity': 'HIGH',
                'title': 'Insufficient Encryption',
                'description': f'Only {encryption_ratio*100:.1f}% of traffic is encrypted',
                'details': {
                    'encryption_ratio': encryption_ratio,
                    'unencrypted_traffic': self._count_unencrypted_traffic(),
                    'total_traffic': self._count_total_traffic()
                },
                'risk': 'Personal data transmitted without adequate protection',
                'remediation': 'Implement TLS encryption for all data transmission',
                'fine_estimate': '€10,000,000'
            })
        
        # Check for unencrypted PII
        unencrypted_pii = self._check_unencrypted_pii()
        if unencrypted_pii:
            violations.append({
                'article': '32',
                'severity': 'CRITICAL',
                'title': 'Unencrypted Personal Data Detected',
                'description': f'Found {len(unencrypted_pii)} instances of unencrypted PII transmission',
                'details': {
                    'detections': unencrypted_pii[:10],
                    'total_count': len(unencrypted_pii),
                    'affected_ips': list(set(d['src_ip'] for d in unencrypted_pii))
                },
                'risk': 'Personal data transmitted without encryption',
                'remediation': 'Enforce TLS for all data transmission, especially for PII',
                'fine_estimate': '€20,000,000'
            })
        
        return violations
    
    def _check_processing_records(self) -> List[Dict]:
        """
        Check records of processing activities
        Article 30: Records of processing activities
        """
        violations = []
        
        # Check if we have processing logs
        recent_alerts = self.redis.get_recent_alerts(100)
        
        if len(recent_alerts) == 0:
            violations.append({
                'article': '30',
                'severity': 'MEDIUM',
                'title': 'Missing Processing Records',
                'description': 'No records of data processing activities found',
                'details': {
                    'records_found': 0,
                    'required': 'Maintain records of all processing activities'
                },
                'risk': 'Inability to demonstrate compliance',
                'remediation': 'Enable comprehensive logging of all data processing activities',
                'fine_estimate': '€5,000,000'
            })
        
        return violations
    
    def _check_data_minimization(self) -> List[Dict]:
        """
        Check data minimization principle
        Article 5: Principles relating to processing of personal data
        """
        violations = []
        
        # Check for excessive data collection
        large_data_transfers = self._detect_large_data_transfers()
        
        if large_data_transfers:
            violations.append({
                'article': '5',
                'severity': 'MEDIUM',
                'title': 'Excessive Data Collection Detected',
                'description': f'Found {len(large_data_transfers)} unusually large data transfers',
                'details': {
                    'large_transfers': large_data_transfers[:10],
                    'total_count': len(large_data_transfers),
                    'average_size_mb': sum(t['size_mb'] for t in large_data_transfers) / len(large_data_transfers) if large_data_transfers else 0
                },
                'risk': 'Collecting more personal data than necessary',
                'remediation': 'Implement data minimization practices, review data collection needs',
                'fine_estimate': '€10,000,000'
            })
        
        return violations
    
    def _check_protection_by_design(self) -> List[Dict]:
        """
        Check data protection by design and by default
        Article 25: Data protection by design and by default
        """
        violations = []
        
        # Check if privacy features are enabled
        privacy_features = {
            'data_anonymization': self._check_data_anonymization(),
            'access_controls': self._check_access_controls(),
            'data_encryption': self._check_encryption_enabled()
        }
        
        missing_features = [f for f, enabled in privacy_features.items() if not enabled]
        
        if missing_features:
            violations.append({
                'article': '25',
                'severity': 'HIGH',
                'title': 'Missing Privacy by Design Features',
                'description': f'Missing privacy features: {", ".join(missing_features)}',
                'details': {
                    'missing_features': missing_features,
                    'implemented_features': [f for f, e in privacy_features.items() if e]
                },
                'risk': 'Data protection not integrated into processing',
                'remediation': 'Implement data anonymization, access controls, and encryption by default',
                'fine_estimate': '€10,000,000'
            })
        
        return violations
    
    def _check_pii_detection(self) -> List[Dict]:
        """
        Detect PII in network traffic
        """
        violations = []
        alerts = self.redis.get_recent_alerts(500)
        
        pii_detections = []
        for alert in alerts:
            alert_str = str(alert)
            for pii_type, pattern in self.PII_PATTERNS.items():
                matches = pattern.findall(alert_str)
                if matches:
                    pii_detections.append({
                        'pii_type': pii_type,
                        'alert_id': alert.get('id'),
                        'src_ip': alert.get('src_ip'),
                        'timestamp': alert.get('timestamp'),
                        'matched_data': [self._mask_pii(match, pii_type) for match in matches[:3]]
                    })
        
        if len(pii_detections) > self.thresholds['pii_detection_threshold']:
            violations.append({
                'article': '5',
                'severity': 'HIGH',
                'title': 'Excessive PII Detected',
                'description': f'Found {len(pii_detections)} instances of PII in network traffic',
                'details': {
                    'detections': pii_detections[:10],
                    'total_count': len(pii_detections),
                    'by_type': self._count_pii_by_type(pii_detections)
                },
                'risk': 'Personal data being transmitted without adequate protection',
                'remediation': 'Review data handling practices, implement data minimization',
                'fine_estimate': '€20,000,000'
            })
        
        return violations
    
    def _mask_pii(self, data: str, pii_type: str) -> str:
        """Mask PII data for safe display"""
        if pii_type == 'email':
            parts = data.split('@')
            return f"{parts[0][:2]}***@{parts[1]}" if len(parts) == 2 else '***'
        elif pii_type == 'phone':
            return data[:3] + '***' + data[-4:] if len(data) > 7 else '***'
        elif pii_type == 'ssn':
            return '***-**-****'
        elif pii_type == 'credit_card':
            return data[:4] + '****' + data[-4:] if len(data) > 8 else '***'
        else:
            return data[:2] + '***' + data[-2:] if len(data) > 4 else '***'
    
    def _calculate_encryption_ratio(self) -> float:
        """Calculate ratio of encrypted traffic"""
        encrypted = 0
        total = 0
        
        flow_keys = self.redis.client.keys("flow:*")
        for key in flow_keys:
            flow = self.redis.client.hgetall(key)
            port = int(flow.get('dst_port', 0))
            total += 1
            if port in [443, 993, 995, 465]:
                encrypted += 1
        
        return encrypted / total if total > 0 else 0
    
    def _count_unencrypted_traffic(self) -> int:
        """Count unencrypted traffic flows"""
        count = 0
        flow_keys = self.redis.client.keys("flow:*")
        for key in flow_keys:
            flow = self.redis.client.hgetall(key)
            port = int(flow.get('dst_port', 0))
            if port in [80, 21, 23, 25]:
                count += 1
        return count
    
    def _count_total_traffic(self) -> int:
        """Count total traffic flows"""
        return len(self.redis.client.keys("flow:*"))
    
    def _check_unencrypted_pii(self) -> List[Dict]:
        """Check for PII transmitted over unencrypted channels"""
        detections = []
        flow_keys = self.redis.client.keys("flow:*")
        
        for key in flow_keys:
            flow = self.redis.client.hgetall(key)
            port = int(flow.get('dst_port', 0))
            
            # Check if traffic is unencrypted
            if port in [80, 21, 23, 25]:
                # Check payload for PII
                payload = flow.get('payload', '')
                for pii_type, pattern in self.PII_PATTERNS.items():
                    if pattern.search(payload):
                        detections.append({
                            'src_ip': flow.get('src_ip'),
                            'dst_ip': flow.get('dst_ip'),
                            'port': port,
                            'pii_type': pii_type,
                            'timestamp': flow.get('last_seen')
                        })
        
        return detections
    
    def _detect_large_data_transfers(self) -> List[Dict]:
        """Detect unusually large data transfers"""
        large_transfers = []
        flow_keys = self.redis.client.keys("flow:*")
        
        for key in flow_keys:
            flow = self.redis.client.hgetall(key)
            size_mb = int(flow.get('byte_count', 0)) / (1024 * 1024)
            
            if size_mb > 100:  # More than 100 MB
                large_transfers.append({
                    'src_ip': flow.get('src_ip'),
                    'dst_ip': flow.get('dst_ip'),
                    'size_mb': round(size_mb, 2),
                    'timestamp': flow.get('last_seen')
                })
        
        return large_transfers
    
    def _check_data_anonymization(self) -> bool:
        """Check if data anonymization is enabled"""
        # Check if anonymization flag is set in Redis
        return self.redis.client.get('gdpr:anonymization_enabled') == 'true'
    
    def _check_access_controls(self) -> bool:
        """Check if access controls are implemented"""
        # Check if access controls are configured
        return len(self.redis.client.smembers('authorized_sources')) > 0
    
    def _check_encryption_enabled(self) -> bool:
        """Check if encryption is enabled"""
        encryption_ratio = self._calculate_encryption_ratio()
        return encryption_ratio > 0.8
    
    def _count_pii_by_type(self, detections: List[Dict]) -> Dict:
        """Count PII detections by type"""
        counts = defaultdict(int)
        for d in detections:
            counts[d['pii_type']] += 1
        return dict(counts)
    
    def _calculate_metrics(self) -> Dict:
        """Calculate GDPR compliance metrics"""
        return {
            'encryption_ratio': self._calculate_encryption_ratio(),
            'unencrypted_pii_count': len(self._check_unencrypted_pii()),
            'pii_detections': self._count_pii_by_type(self._check_pii_detection()[0]['details']['detections'] if self._check_pii_detection() else {}),
            'large_transfers_count': len(self._detect_large_data_transfers()),
            'data_retention_compliant': self._is_data_retention_compliant(),
            'breach_notification_compliant': self._is_breach_notification_compliant()
        }
    
    def _is_data_retention_compliant(self) -> bool:
        """Check if data retention is compliant"""
        alert_keys = self.redis.client.keys("alert:*")
        for key in alert_keys:
            ttl = self.redis.client.ttl(key)
            if ttl > 0 and ttl > self.thresholds['max_retention_days'] * 86400:
                return False
        return True
    
    def _is_breach_notification_compliant(self) -> bool:
        """Check if breach notification is compliant"""
        alerts = self.redis.get_recent_alerts(100)
        for alert in alerts:
            if alert.get('anomaly_score', 0) > self.thresholds['breach_severity_threshold']:
                breach_time = alert.get('timestamp')
                if breach_time:
                    try:
                        breach_dt = datetime.fromisoformat(breach_time)
                        hours_since = (datetime.now() - breach_dt).total_seconds() / 3600
                        if hours_since > self.thresholds['breach_notification_hours']:
                            return False
                    except:
                        pass
        return True
    
    def _calculate_compliance_score(self, violations: List[Dict], metrics: Dict) -> float:
        """Calculate overall compliance score"""
        score = 100.0
        
        # Deduct for violations
        for violation in violations:
            severity = violation.get('severity', 'MEDIUM')
            if severity == 'CRITICAL':
                score -= 25
            elif severity == 'HIGH':
                score -= 15
            elif severity == 'MEDIUM':
                score -= 10
            else:
                score -= 5
        
        # Adjust based on metrics
        if metrics.get('encryption_ratio', 1.0) < 0.8:
            score -= 20
        if metrics.get('unencrypted_pii_count', 0) > 0:
            score -= 15
        
        return max(0, score)
    
    def get_violations_summary(self) -> Dict:
        """Get summary of GDPR violations"""
        audit = self.audit()
        
        return {
            'total_violations': len(audit['violations']),
            'by_article': {
                v.get('article', 'Unknown'): sum(1 for v2 in audit['violations'] if v2.get('article') == v.get('article'))
                for v in audit['violations']
            },
            'by_severity': {
                'CRITICAL': sum(1 for v in audit['violations'] if v.get('severity') == 'CRITICAL'),
                'HIGH': sum(1 for v in audit['violations'] if v.get('severity') == 'HIGH'),
                'MEDIUM': sum(1 for v in audit['violations'] if v.get('severity') == 'MEDIUM'),
                'LOW': sum(1 for v in audit['violations'] if v.get('severity') == 'LOW')
            },
            'compliance_score': audit.get('compliance_score', 0),
            'status': audit['status'],
            'pii_detections': self._count_pii_by_type(self._check_pii_detection()[0]['details']['detections'] if self._check_pii_detection() else {})
        }