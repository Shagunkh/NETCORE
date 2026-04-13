# app/compliance/hipaa.py
"""
HIPAA Compliance for Network NIDS
Health Insurance Portability and Accountability Act - Healthcare data privacy and security
"""
import json
import re
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple

class HIPAACompliance:
    """
    HIPAA Compliance Checker
    Monitors network traffic for HIPAA violations
    """
    
    # HIPAA Standards with descriptions
    STANDARDS = {
        '164.308(a)(1)': 'Security Management Process',
        '164.308(a)(1)(ii)(D)': 'Information System Activity Review',
        '164.308(a)(3)': 'Workforce Security',
        '164.308(a)(4)': 'Information Access Management',
        '164.308(a)(5)': 'Security Awareness and Training',
        '164.308(a)(6)': 'Security Incident Procedures',
        '164.308(a)(7)': 'Contingency Plan',
        '164.308(a)(8)': 'Evaluation',
        '164.310(a)(1)': 'Facility Access Controls',
        '164.310(b)': 'Workstation Use',
        '164.310(c)': 'Workstation Security',
        '164.312(a)(1)': 'Access Control',
        '164.312(a)(2)(i)': 'Unique User Identification',
        '164.312(a)(2)(ii)': 'Emergency Access Procedure',
        '164.312(b)': 'Audit Controls',
        '164.312(c)(1)': 'Integrity',
        '164.312(d)': 'Person or Entity Authentication',
        '164.312(e)(1)': 'Transmission Security',
        '164.312(e)(2)(i)': 'Integrity Controls',
        '164.312(e)(2)(ii)': 'Encryption'
    }
    
    # PHI (Protected Health Information) patterns
    PHI_PATTERNS = {
        'ssn': re.compile(r'\b\d{3}-\d{2}-\d{4}\b'),
        'medical_record': re.compile(r'\bMRN[-\s]?\d{6,10}\b', re.IGNORECASE),
        'patient_id': re.compile(r'\bPID[-\s]?\d{6,10}\b', re.IGNORECASE),
        'diagnosis': re.compile(r'\b(?:diagnosis|dx)[:\s]+[A-Za-z\s]+\b', re.IGNORECASE),
        'medication': re.compile(r'\b(?:medication|rx)[:\s]+[A-Za-z\s]+\b', re.IGNORECASE),
        'doctor_name': re.compile(r'\b(?:Dr\.|Doctor)[:\s]+[A-Z][a-z]+\s[A-Z][a-z]+\b', re.IGNORECASE),
        'date_of_birth': re.compile(r'\b\d{1,2}/\d{1,2}/\d{2,4}\b'),
        'health_insurance': re.compile(r'\b(?:insurance|policy)[:\s]+[A-Z0-9]{6,15}\b', re.IGNORECASE),
        'treatment': re.compile(r'\b(?:treatment|procedure)[:\s]+[A-Za-z\s]+\b', re.IGNORECASE),
        'lab_result': re.compile(r'\b(?:lab|result)[:\s]+[A-Za-z0-9\s]+\b', re.IGNORECASE)
    }
    
    def __init__(self, redis_client, asset_manager):
        """
        Initialize HIPAA Compliance Checker
        
        Args:
            redis_client: Redis client instance
            asset_manager: CriticalAssetManager instance
        """
        self.redis = redis_client
        self.asset_manager = asset_manager
        
        # HIPAA thresholds
        self.thresholds = {
            'phi_detection_threshold': 5,           # Alert after 5 PHI detections
            'min_encryption_ratio': 0.95,           # 95% of traffic must be encrypted
            'max_failed_access_attempts': 5,        # Max failed attempts before lockout
            'audit_log_retention_days': 1825,       # 5 years audit log retention
            'breach_reporting_hours': 60,           # Report breaches within 60 days
            'min_audit_events_per_hour': 10         # Minimum audit events expected
        }
        
        print("   ✅ HIPAA Compliance Monitor: Ready")
        print("   ✅ PHI Scanner: Active")
        print("   ✅ Access Control Monitor: Active")
        print("   ✅ Audit Log Monitor: Active")
    
    def audit(self) -> Dict:
        """
        Run full HIPAA compliance audit
        
        Returns:
            Dict with compliance status and violations
        """
        violations = []
        
        # 1. 164.312(e)(1) - Check transmission security (encryption)
        encryption = self._check_transmission_security()
        if encryption:
            violations.extend(encryption)
        
        # 2. 164.312(b) - Check audit controls
        audit_controls = self._check_audit_controls()
        if audit_controls:
            violations.extend(audit_controls)
        
        # 3. 164.308(a)(1)(ii)(D) - Check information system activity review
        activity_review = self._check_activity_review()
        if activity_review:
            violations.extend(activity_review)
        
        # 4. 164.312(a)(1) - Check access control
        access_control = self._check_access_control()
        if access_control:
            violations.extend(access_control)
        
        # 5. 164.308(a)(6) - Check security incident procedures
        incident_procedures = self._check_incident_procedures()
        if incident_procedures:
            violations.extend(incident_procedures)
        
        # 6. 164.312(d) - Check authentication
        authentication = self._check_authentication()
        if authentication:
            violations.extend(authentication)
        
        # 7. Check PHI detection
        phi_detections = self._check_phi_detection()
        if phi_detections:
            violations.extend(phi_detections)
        
        # 8. Check unauthorized access to ePHI
        unauthorized_access = self._check_unauthorized_ephi_access()
        if unauthorized_access:
            violations.extend(unauthorized_access)
        
        # Calculate metrics
        metrics = self._calculate_metrics()
        
        return {
            'framework': 'HIPAA',
            'status': 'COMPLIANT' if len(violations) == 0 else 'NON_COMPLIANT',
            'violations': violations,
            'metrics': metrics,
            'ephi_assets': self.asset_manager.get_assets_for_compliance('HIPAA') if self.asset_manager else [],
            'last_audit': datetime.now().isoformat(),
            'compliance_score': self._calculate_compliance_score(violations, metrics)
        }
    
    def _check_transmission_security(self) -> List[Dict]:
        """
        Check transmission security
        164.312(e)(1): Implement technical security measures to guard against unauthorized access to ePHI
        """
        violations = []
        
        # Check encryption ratio
        encryption_ratio = self._calculate_encryption_ratio()
        
        if encryption_ratio < self.thresholds['min_encryption_ratio']:
            # Find unencrypted flows containing PHI
            unencrypted_phi = self._find_unencrypted_phi()
            
            violations.append({
                'standard': '164.312(e)(1)',
                'severity': 'CRITICAL',
                'title': 'Insufficient Transmission Security',
                'description': f'Only {encryption_ratio*100:.1f}% of traffic is encrypted (requires {self.thresholds["min_encryption_ratio"]*100}%)',
                'details': {
                    'encryption_ratio': encryption_ratio,
                    'unencrypted_traffic_count': self._count_unencrypted_traffic(),
                    'unencrypted_phi_examples': unencrypted_phi[:5] if unencrypted_phi else [],
                    'total_unencrypted_phi': len(unencrypted_phi)
                },
                'risk': 'ePHI transmitted without encryption - potential data breach',
                'remediation': 'Implement TLS 1.3 encryption for all ePHI transmission',
                'fine_estimate': '$1,500,000 per violation'
            })
        
        return violations
    
    def _check_audit_controls(self) -> List[Dict]:
        """
        Check audit controls
        164.312(b): Implement hardware, software, and/or procedural mechanisms to record and examine activity
        """
        violations = []
        
        # Check if audit logs exist
        recent_alerts = self.redis.get_recent_alerts(100)
        
        if len(recent_alerts) < self.thresholds['min_audit_events_per_hour']:
            violations.append({
                'standard': '164.312(b)',
                'severity': 'HIGH',
                'title': 'Insufficient Audit Controls',
                'description': f'Only {len(recent_alerts)} audit events found (expected {self.thresholds["min_audit_events_per_hour"]}+ per hour)',
                'details': {
                    'events_found': len(recent_alerts),
                    'expected_minimum': self.thresholds['min_audit_events_per_hour'],
                    'time_period': 'last hour'
                },
                'risk': 'Unable to detect and investigate security incidents',
                'remediation': 'Enable comprehensive audit logging for all ePHI access',
                'fine_estimate': '$1,500,000'
            })
        
        # Check audit log retention
        audit_log_retention = self._check_audit_retention()
        if audit_log_retention:
            violations.append(audit_log_retention)
        
        return violations
    
    def _check_audit_retention(self) -> Optional[Dict]:
        """
        Check audit log retention
        HIPAA requires 6 years of audit log retention
        """
        # Check oldest audit log
        oldest_key = None
        oldest_age = 0
        
        alert_keys = self.redis.client.keys("alert:*")
        for key in alert_keys:
            ttl = self.redis.client.ttl(key)
            if ttl > oldest_age:
                oldest_age = ttl
                oldest_key = key
        
        if oldest_age < self.thresholds['audit_log_retention_days'] * 86400:
            return {
                'standard': '164.312(b)',
                'severity': 'MEDIUM',
                'title': 'Insufficient Audit Log Retention',
                'description': f'Audit logs retained for only {oldest_age/86400:.0f} days (requires {self.thresholds["audit_log_retention_days"]} days)',
                'details': {
                    'current_retention_days': oldest_age / 86400,
                    'required_retention_days': self.thresholds['audit_log_retention_days'],
                    'oldest_log': oldest_key
                },
                'risk': 'Unable to provide audit trail for security incidents',
                'remediation': 'Increase audit log retention to 6 years',
                'fine_estimate': '$1,500,000'
            }
        
        return None
    
    def _check_activity_review(self) -> List[Dict]:
        """
        Check information system activity review
        164.308(a)(1)(ii)(D): Implement procedures to regularly review records of information system activity
        """
        violations = []
        
        # Check if there are recent security reviews
        review_key = self.redis.client.get('hipaa:last_review')
        if not review_key:
            violations.append({
                'standard': '164.308(a)(1)(ii)(D)',
                'severity': 'MEDIUM',
                'title': 'Missing Activity Reviews',
                'description': 'No records of regular system activity reviews found',
                'details': {
                    'last_review': None,
                    'recommendation': 'Conduct monthly reviews of audit logs'
                },
                'risk': 'Unable to detect security incidents in a timely manner',
                'remediation': 'Implement regular review of security logs and document reviews',
                'fine_estimate': '$500,000'
            })
        
        return violations
    
    def _check_access_control(self) -> List[Dict]:
        """
        Check access control
        164.312(a)(1): Implement technical policies and procedures for electronic information systems
        """
        violations = []
        
        # Check for unauthorized access attempts
        failed_access = self._count_failed_access_attempts()
        
        if failed_access > self.thresholds['max_failed_access_attempts']:
            violations.append({
                'standard': '164.312(a)(1)',
                'severity': 'HIGH',
                'title': 'Excessive Failed Access Attempts',
                'description': f'Found {failed_access} failed access attempts (threshold: {self.thresholds["max_failed_access_attempts"]})',
                'details': {
                    'failed_attempts': failed_access,
                    'threshold': self.thresholds['max_failed_access_attempts'],
                    'sources': self._get_failed_access_sources()
                },
                'risk': 'Potential brute force attack on ePHI systems',
                'remediation': 'Implement account lockout after 5 failed attempts',
                'fine_estimate': '$1,500,000'
            })
        
        return violations
    
    def _check_incident_procedures(self) -> List[Dict]:
        """
        Check security incident procedures
        164.308(a)(6): Identify and respond to suspected or known security incidents
        """
        violations = []
        
        # Check if incidents were reported within required timeframe
        high_severity_alerts = self._get_high_severity_alerts()
        delayed_response = []
        
        for alert in high_severity_alerts:
            response_time = self._get_response_time(alert)
            if response_time > self.thresholds['breach_reporting_hours']:
                delayed_response.append({
                    'alert_id': alert.get('id'),
                    'response_hours': response_time,
                    'threshold': self.thresholds['breach_reporting_hours']
                })
        
        if delayed_response:
            violations.append({
                'standard': '164.308(a)(6)',
                'severity': 'HIGH',
                'title': 'Delayed Incident Response',
                'description': f'Found {len(delayed_response)} security incidents with delayed response',
                'details': {
                    'delayed_incidents': delayed_response[:5],
                    'total_count': len(delayed_response),
                    'max_delay_hours': max(d['response_hours'] for d in delayed_response) if delayed_response else 0
                },
                'risk': 'Security incidents not addressed promptly',
                'remediation': 'Implement automated incident response and notification',
                'fine_estimate': '$1,500,000'
            })
        
        return violations
    
    def _check_authentication(self) -> List[Dict]:
        """
        Check authentication
        164.312(d): Implement procedures to verify that a person or entity seeking access is the one claimed
        """
        violations = []
        
        # Check for weak authentication patterns
        weak_auth_patterns = self._detect_weak_authentication()
        
        if weak_auth_patterns:
            violations.append({
                'standard': '164.312(d)',
                'severity': 'HIGH',
                'title': 'Weak Authentication Detected',
                'description': f'Found {len(weak_auth_patterns)} instances of weak authentication',
                'details': {
                    'weak_patterns': weak_auth_patterns[:10],
                    'total_count': len(weak_auth_patterns),
                    'patterns': ['default_credentials', 'weak_passwords', 'no_mfa']
                },
                'risk': 'Unauthorized access to ePHI through weak authentication',
                'remediation': 'Implement strong password policies and multi-factor authentication',
                'fine_estimate': '$1,500,000'
            })
        
        return violations
    
    def _check_phi_detection(self) -> List[Dict]:
        """
        Detect PHI in network traffic
        """
        violations = []
        alerts = self.redis.get_recent_alerts(500)
        
        phi_detections = []
        for alert in alerts:
            alert_str = str(alert)
            for phi_type, pattern in self.PHI_PATTERNS.items():
                matches = pattern.findall(alert_str)
                if matches:
                    phi_detections.append({
                        'phi_type': phi_type,
                        'alert_id': alert.get('id'),
                        'src_ip': alert.get('src_ip'),
                        'timestamp': alert.get('timestamp'),
                        'matched_data': [self._mask_phi(match, phi_type) for match in matches[:3]]
                    })
        
        if len(phi_detections) > self.thresholds['phi_detection_threshold']:
            violations.append({
                'standard': '164.312(e)(1)',
                'severity': 'CRITICAL',
                'title': 'Excessive PHI Detected',
                'description': f'Found {len(phi_detections)} instances of PHI in network traffic',
                'details': {
                    'detections': phi_detections[:10],
                    'total_count': len(phi_detections),
                    'by_type': self._count_phi_by_type(phi_detections)
                },
                'risk': 'Protected Health Information being transmitted without adequate protection',
                'remediation': 'Encrypt all PHI transmission, implement data loss prevention',
                'fine_estimate': '$1,500,000 per violation'
            })
        
        return violations
    
    def _check_unauthorized_ephi_access(self) -> List[Dict]:
        """
        Check for unauthorized access to ePHI
        """
        violations = []
        
        ephi_assets = self.asset_manager.get_assets_for_compliance('HIPAA') if self.asset_manager else []
        unauthorized_access = []
        
        flow_keys = self.redis.client.keys("flow:*")
        for key in flow_keys:
            flow = self.redis.client.hgetall(key)
            dst_ip = flow.get('dst_ip', '')
            
            if dst_ip in ephi_assets:
                src_ip = flow.get('src_ip', '')
                # Check if source is authorized (internal healthcare systems)
                is_authorized = self._is_authorized_ephi_source(src_ip)
                
                if not is_authorized:
                    unauthorized_access.append({
                        'src_ip': src_ip,
                        'dst_ip': dst_ip,
                        'bytes': flow.get('byte_count', 0),
                        'timestamp': flow.get('last_seen')
                    })
        
        if unauthorized_access:
            violations.append({
                'standard': '164.312(a)(1)',
                'severity': 'HIGH',
                'title': 'Unauthorized ePHI Access Detected',
                'description': f'Found {len(unauthorized_access)} unauthorized accesses to ePHI systems',
                'details': {
                    'unauthorized_access': unauthorized_access[:10],
                    'total_count': len(unauthorized_access),
                    'affected_ephi_systems': list(set(a['dst_ip'] for a in unauthorized_access))
                },
                'risk': 'ePHI accessed by unauthorized entities',
                'remediation': 'Implement strict access controls and network segmentation for ePHI systems',
                'fine_estimate': '$1,500,000'
            })
        
        return violations
    
    def _mask_phi(self, data: str, phi_type: str) -> str:
        """Mask PHI data for safe display"""
        if phi_type == 'ssn':
            return '***-**-****'
        elif phi_type == 'medical_record':
            return 'MRN-******'
        elif phi_type == 'patient_id':
            return 'PID-******'
        elif phi_type == 'date_of_birth':
            return '**/**/****'
        elif phi_type == 'health_insurance':
            return 'INS-******'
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
    
    def _find_unencrypted_phi(self) -> List[Dict]:
        """Find PHI transmitted over unencrypted channels"""
        detections = []
        flow_keys = self.redis.client.keys("flow:*")
        
        for key in flow_keys:
            flow = self.redis.client.hgetall(key)
            port = int(flow.get('dst_port', 0))
            
            if port in [80, 21, 23, 25]:
                payload = flow.get('payload', '')
                for phi_type, pattern in self.PHI_PATTERNS.items():
                    if pattern.search(payload):
                        detections.append({
                            'src_ip': flow.get('src_ip'),
                            'dst_ip': flow.get('dst_ip'),
                            'port': port,
                            'phi_type': phi_type,
                            'timestamp': flow.get('last_seen')
                        })
        
        return detections
    
    def _count_failed_access_attempts(self) -> int:
        """Count failed access attempts"""
        alerts = self.redis.get_recent_alerts(500)
        failed = 0
        
        for alert in alerts:
            if 'brute' in str(alert.get('threat_level', '')).lower() or 'failed' in str(alert).lower():
                failed += 1
        
        return failed
    
    def _get_failed_access_sources(self) -> List[str]:
        """Get sources of failed access attempts"""
        sources = []
        alerts = self.redis.get_recent_alerts(500)
        
        for alert in alerts:
            if 'brute' in str(alert.get('threat_level', '')).lower():
                sources.append(alert.get('src_ip', 'unknown'))
        
        return list(set(sources))[:10]
    
    def _get_high_severity_alerts(self) -> List[Dict]:
        """Get high severity alerts"""
        alerts = self.redis.get_recent_alerts(500)
        return [a for a in alerts if a.get('threat_level') in ['HIGH', 'CRITICAL', 'ZERO-DAY']]
    
    def _get_response_time(self, alert: Dict) -> float:
        """Calculate response time for alert"""
        alert_time = alert.get('timestamp')
        if alert_time:
            try:
                alert_dt = datetime.fromisoformat(alert_time)
                return (datetime.now() - alert_dt).total_seconds() / 3600
            except:
                pass
        return 0
    
    def _detect_weak_authentication(self) -> List[Dict]:
        """Detect weak authentication patterns"""
        weak_patterns = []
        alerts = self.redis.get_recent_alerts(500)
        
        weak_credentials = ['admin', 'password', '123456', 'default', 'test']
        
        for alert in alerts:
            alert_str = str(alert).lower()
            for cred in weak_credentials:
                if cred in alert_str:
                    weak_patterns.append({
                        'alert_id': alert.get('id'),
                        'src_ip': alert.get('src_ip'),
                        'pattern': cred,
                        'timestamp': alert.get('timestamp')
                    })
        
        return weak_patterns
    
    def _is_authorized_ephi_source(self, ip: str) -> bool:
        """Check if source is authorized to access ePHI"""
        # Authorized sources are internal healthcare systems
        authorized_prefixes = ['10.', '172.16.', '172.17.', '172.18.', '172.19.',
                               '172.20.', '172.21.', '172.22.', '172.23.', '172.24.',
                               '172.25.', '172.26.', '172.27.', '172.28.', '172.29.',
                               '172.30.', '172.31.', '192.168.']
        
        return any(ip.startswith(prefix) for prefix in authorized_prefixes)
    
    def _count_phi_by_type(self, detections: List[Dict]) -> Dict:
        """Count PHI detections by type"""
        counts = defaultdict(int)
        for d in detections:
            counts[d['phi_type']] += 1
        return dict(counts)
    
    def _calculate_metrics(self) -> Dict:
        """Calculate HIPAA compliance metrics"""
        return {
            'encryption_ratio': self._calculate_encryption_ratio(),
            'unencrypted_phi_count': len(self._find_unencrypted_phi()),
            'phi_detections': self._count_phi_by_type(self._check_phi_detection()[0]['details']['detections'] if self._check_phi_detection() else {}),
            'failed_access_attempts': self._count_failed_access_attempts(),
            'audit_retention_compliant': self._is_audit_retention_compliant(),
            'incident_response_compliant': self._is_incident_response_compliant()
        }
    
    def _is_audit_retention_compliant(self) -> bool:
        """Check if audit retention is compliant"""
        alert_keys = self.redis.client.keys("alert:*")
        for key in alert_keys:
            ttl = self.redis.client.ttl(key)
            if ttl > 0 and ttl < self.thresholds['audit_log_retention_days'] * 86400:
                return False
        return True
    
    def _is_incident_response_compliant(self) -> bool:
        """Check if incident response is compliant"""
        high_alerts = self._get_high_severity_alerts()
        for alert in high_alerts:
            response_time = self._get_response_time(alert)
            if response_time > self.thresholds['breach_reporting_hours']:
                return False
        return True
    
    def _calculate_compliance_score(self, violations: List[Dict], metrics: Dict) -> float:
        """Calculate overall compliance score"""
        score = 100.0
        
        # Deduct for violations
        for violation in violations:
            severity = violation.get('severity', 'MEDIUM')
            if severity == 'CRITICAL':
                score -= 30
            elif severity == 'HIGH':
                score -= 20
            elif severity == 'MEDIUM':
                score -= 10
            else:
                score -= 5
        
        # Adjust based on metrics
        if metrics.get('encryption_ratio', 1.0) < self.thresholds['min_encryption_ratio']:
            score -= 25
        if metrics.get('unencrypted_phi_count', 0) > 0:
            score -= 20
        if metrics.get('phi_detections', 0) > self.thresholds['phi_detection_threshold']:
            score -= 15
        
        return max(0, score)
    
    def get_violations_summary(self) -> Dict:
        """Get summary of HIPAA violations"""
        audit = self.audit()
        
        return {
            'total_violations': len(audit['violations']),
            'by_standard': {
                v.get('standard', 'Unknown'): sum(1 for v2 in audit['violations'] if v2.get('standard') == v.get('standard'))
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
            'phi_detections': self._count_phi_by_type(self._check_phi_detection()[0]['details']['detections'] if self._check_phi_detection() else {}),
            'encryption_status': f"{audit.get('metrics', {}).get('encryption_ratio', 0)*100:.1f}% encrypted"
        }