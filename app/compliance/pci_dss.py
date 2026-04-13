# app/compliance/pci_dss.py
"""
PCI-DSS Compliance for Network NIDS
Detects violations from network traffic patterns for Payment Card Industry Data Security Standard
"""
import json
import re
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Dict, List, Tuple, Optional
import numpy as np

class PCIDSSCompliance:
    """
    PCI-DSS Compliance Checker
    Monitors network traffic for PCI-DSS violations
    """
    
    # PCI-DSS Requirements with descriptions
    REQUIREMENTS = {
        '1.1': 'Establish firewall and router configuration standards',
        '1.2': 'Build firewall and router configurations that restrict connections',
        '2.1': 'Always change vendor-supplied defaults',
        '2.2': 'Develop configuration standards for all system components',
        '3.1': 'Keep cardholder data storage to a minimum',
        '3.2': 'Do not store sensitive authentication data after authorization',
        '4.1': 'Use strong cryptography to protect cardholder data',
        '7.1': 'Limit access to cardholder data to business need to know',
        '8.1': 'Define and implement policies and procedures for user identification',
        '8.1.6': 'Limit repeated access attempts by locking out user ID',
        '10.5': 'Secure audit trails',
        '10.5.5': 'Use file-integrity monitoring to detect unauthorized changes',
        '11.4': 'Deploy network intrusion detection systems',
        '12.10': 'Implement an incident response plan'
    }
    
    def __init__(self, redis_client, asset_manager):
        """
        Initialize PCI-DSS Compliance Checker
        
        Args:
            redis_client: Redis client instance
            asset_manager: CriticalAssetManager instance
        """
        self.redis = redis_client
        self.asset_manager = asset_manager
        
        # Known payment gateways (can be extended from threat intel)
        self.payment_gateways = set()
        self._load_payment_gateways()
        
        # Credit card patterns
        self.card_patterns = {
            'VISA': re.compile(r'\b4[0-9]{12}(?:[0-9]{3})?\b'),
            'MASTERCARD': re.compile(r'\b5[1-5][0-9]{14}\b'),
            'AMEX': re.compile(r'\b3[47][0-9]{13}\b'),
            'DISCOVER': re.compile(r'\b6(?:011|5[0-9]{2})[0-9]{12}\b'),
            'JCB': re.compile(r'\b(?:2131|1800|35\d{3})\d{11}\b')
        }
        
        # Compliance thresholds
        self.thresholds = {
            'max_brute_force_attempts': 5,
            'max_data_exfiltration_factor': 5,  # 5x normal traffic
            'min_encryption_ratio': 0.9,  # 90% of traffic must be encrypted
            'max_unencrypted_payment_traffic': 0
        }
        
        print("   ✅ PCI-DSS Compliance Monitor: Ready")
        print("   ✅ Payment Gateway Monitor: Active")
        print("   ✅ Card Data Scanner: Active")
    
    def _load_payment_gateways(self):
        """Load known payment gateways from Redis"""
        try:
            gateways = self.redis.client.smembers('payment_gateways')
            self.payment_gateways = set(gateways)
        except Exception as e:
            print(f"   ⚠️ Failed to load payment gateways: {e}")
    
    def add_payment_gateway(self, ip: str):
        """Add a known payment gateway IP"""
        self.payment_gateways.add(ip)
        self.redis.client.sadd('payment_gateways', ip)
    
    def audit(self) -> Dict:
        """
        Run full PCI-DSS compliance audit
        
        Returns:
            Dict with compliance status and violations
        """
        violations = []
        
        # 1. Requirement 4.1 - Check unencrypted payment traffic
        unencrypted = self._check_unencrypted_payment_traffic()
        if unencrypted:
            violations.extend(unencrypted)
        
        # 2. Requirement 7.1 - Check unauthorized CDE access
        unauthorized = self._check_unauthorized_cde_access()
        if unauthorized:
            violations.extend(unauthorized)
        
        # 3. Requirement 8.1.6 - Check brute force attacks
        brute_force = self._check_brute_force_payment()
        if brute_force:
            violations.extend(brute_force)
        
        # 4. Requirement 10.5.5 - Check data exfiltration
        exfiltration = self._check_data_exfiltration()
        if exfiltration:
            violations.extend(exfiltration)
        
        # 5. Requirement 3.2 - Check card data detection
        card_data = self._check_card_data_detection()
        if card_data:
            violations.extend(card_data)
        
        # 6. Requirement 1.1 - Check firewall rules
        firewall = self._check_firewall_rules()
        if firewall:
            violations.extend(firewall)
        
        # 7. Requirement 2.2 - Check default credentials
        default_creds = self._check_default_credentials()
        if default_creds:
            violations.extend(default_creds)
        
        # Calculate compliance metrics
        metrics = self._calculate_metrics()
        
        return {
            'framework': 'PCI-DSS',
            'status': 'COMPLIANT' if len(violations) == 0 else 'NON_COMPLIANT',
            'violations': violations,
            'metrics': metrics,
            'cde_servers': self.asset_manager.get_assets_for_compliance('PCI_DSS') if self.asset_manager else [],
            'payment_gateways_monitored': list(self.payment_gateways),
            'last_audit': datetime.now().isoformat(),
            'compliance_score': self._calculate_compliance_score(violations, metrics)
        }
    
    def _check_unencrypted_payment_traffic(self) -> List[Dict]:
        """
        Check for unencrypted traffic to payment gateways
        Requirement 4.1: Use strong cryptography to protect cardholder data
        """
        violations = []
        flow_keys = self.redis.client.keys("flow:*")
        
        unencrypted_count = 0
        unencrypted_flows = []
        
        for key in flow_keys:
            flow = self.redis.client.hgetall(key)
            dst_ip = flow.get('dst_ip', '')
            dst_port = flow.get('dst_port', '')
            
            # Check if destination is a payment gateway
            if dst_ip in self.payment_gateways:
                # HTTP (port 80) is unencrypted
                if dst_port == '80':
                    unencrypted_count += 1
                    unencrypted_flows.append({
                        'src_ip': flow.get('src_ip', ''),
                        'dst_ip': dst_ip,
                        'dst_port': dst_port,
                        'bytes': flow.get('byte_count', 0),
                        'timestamp': flow.get('last_seen', datetime.now().isoformat())
                    })
        
        if unencrypted_count > 0:
            violations.append({
                'requirement': '4.1',
                'severity': 'CRITICAL',
                'title': 'Unencrypted Payment Traffic Detected',
                'description': f'Found {unencrypted_count} unencrypted connections to payment gateways',
                'details': {
                    'unencrypted_flows': unencrypted_flows[:10],  # Limit to 10 examples
                    'total_count': unencrypted_count,
                    'affected_gateways': list(set(f['dst_ip'] for f in unencrypted_flows))
                },
                'risk': 'Cardholder data could be intercepted in transit',
                'remediation': 'Use HTTPS (port 443) instead of HTTP for all payment traffic',
                'fine_estimate': '$500,000 - $1,000,000 per violation'
            })
        
        return violations
    
    def _check_unauthorized_cde_access(self) -> List[Dict]:
        """
        Check for unauthorized access to Cardholder Data Environment
        Requirement 7.1: Limit access to cardholder data to business need to know
        """
        violations = []
        cde_servers = self.asset_manager.get_assets_for_compliance('PCI_DSS') if self.asset_manager else []
        
        if not cde_servers:
            return violations
        
        flow_keys = self.redis.client.keys("flow:*")
        unauthorized_access = []
        
        for key in flow_keys:
            flow = self.redis.client.hgetall(key)
            dst_ip = flow.get('dst_ip', '')
            
            if dst_ip in cde_servers:
                src_ip = flow.get('src_ip', '')
                
                # Check if source is authorized (internal IPs with business need)
                # For demo, we consider all internal IPs as potentially authorized
                # In production, you'd have a whitelist of authorized sources
                is_authorized = src_ip.startswith(('10.', '172.16.', '172.17.', '172.18.', '172.19.',
                                                    '172.20.', '172.21.', '172.22.', '172.23.', '172.24.',
                                                    '172.25.', '172.26.', '172.27.', '172.28.', '172.29.',
                                                    '172.30.', '172.31.', '192.168.'))
                
                if not is_authorized:
                    unauthorized_access.append({
                        'src_ip': src_ip,
                        'dst_ip': dst_ip,
                        'bytes': flow.get('byte_count', 0),
                        'packets': flow.get('packet_count', 0),
                        'timestamp': flow.get('last_seen', datetime.now().isoformat())
                    })
        
        if unauthorized_access:
            violations.append({
                'requirement': '7.1',
                'severity': 'HIGH',
                'title': 'Unauthorized CDE Access Detected',
                'description': f'Found {len(unauthorized_access)} unauthorized access attempts to cardholder data environment',
                'details': {
                    'unauthorized_access': unauthorized_access[:10],
                    'total_count': len(unauthorized_access),
                    'affected_cde_servers': list(set(a['dst_ip'] for a in unauthorized_access))
                },
                'risk': 'Cardholder data exposure to unauthorized entities',
                'remediation': 'Implement strict access controls and network segmentation',
                'fine_estimate': '$100,000 - $500,000 per violation'
            })
        
        return violations
    
    def _check_brute_force_payment(self) -> List[Dict]:
        """
        Check for brute force attacks on payment systems
        Requirement 8.1.6: Limit repeated access attempts by locking out user ID
        """
        violations = []
        cde_servers = self.asset_manager.get_assets_for_compliance('PCI_DSS') if self.asset_manager else []
        alerts = self.redis.get_recent_alerts(1000)
        
        failed_attempts = defaultdict(int)
        attempt_details = defaultdict(list)
        
        for alert in alerts:
            dst_ip = alert.get('dst_ip', '')
            if cde_servers and dst_ip in cde_servers:
                threat_level = str(alert.get('threat_level', '')).lower()
                if 'brute' in threat_level or 'force' in threat_level:
                    src_ip = alert.get('src_ip', '')
                    failed_attempts[src_ip] += 1
                    attempt_details[src_ip].append({
                        'dst_ip': dst_ip,
                        'timestamp': alert.get('timestamp'),
                        'score': alert.get('anomaly_score', 0)
                    })
        
        for ip, count in failed_attempts.items():
            if count > self.thresholds['max_brute_force_attempts']:
                violations.append({
                    'requirement': '8.1.6',
                    'severity': 'HIGH',
                    'title': 'Brute Force Attack on Payment System',
                    'description': f'Detected {count} brute force attempts from {ip}',
                    'details': {
                        'attacker_ip': ip,
                        'attempts': count,
                        'targets': list(set(a['dst_ip'] for a in attempt_details[ip])),
                        'recent_attempts': attempt_details[ip][:5]
                    },
                    'risk': 'Account compromise leading to cardholder data theft',
                    'remediation': 'Implement account lockout after 5 failed attempts, enable MFA, use CAPTCHA',
                    'fine_estimate': '$250,000 - $1,000,000'
                })
        
        return violations
    
    def _check_data_exfiltration(self) -> List[Dict]:
        """
        Check for unusual data transfer patterns
        Requirement 10.5.5: Use file-integrity monitoring to detect unauthorized changes
        """
        violations = []
        
        # Get flows in last hour
        flows = self._get_recent_flows(hours=1)
        
        # Calculate data volume per source IP
        ip_volume = defaultdict(int)
        for flow in flows:
            src_ip = flow.get('src_ip', '')
            try:
                ip_volume[src_ip] += int(flow.get('byte_count', 0))
            except ValueError:
                pass
        
        # Get baselines from UEBA
        for ip, volume in ip_volume.items():
            baseline = self._get_baseline_volume(ip)
            if baseline and volume > baseline * self.thresholds['max_data_exfiltration_factor']:
                violations.append({
                    'requirement': '10.5.5',
                    'severity': 'MEDIUM',
                    'title': 'Suspicious Data Transfer Detected',
                    'description': f'Unusual data transfer from {ip}: {volume / (1024*1024):.1f} MB',
                    'details': {
                        'ip': ip,
                        'volume_mb': volume / (1024 * 1024),
                        'baseline_mb': baseline / (1024 * 1024),
                        'increase_factor': volume / baseline,
                        'threshold': self.thresholds['max_data_exfiltration_factor']
                    },
                    'risk': 'Possible cardholder data exfiltration',
                    'remediation': 'Investigate source of large data transfers, implement DLP controls',
                    'fine_estimate': '$50,000 - $500,000'
                })
        
        return violations
    
    def _check_card_data_detection(self) -> List[Dict]:
        """
        Check for credit card data in logs and alerts
        Requirement 3.2: Do not store sensitive authentication data after authorization
        """
        violations = []
        alerts = self.redis.get_recent_alerts(500)
        
        card_detections = []
        
        for alert in alerts:
            alert_str = str(alert)
            for card_type, pattern in self.card_patterns.items():
                matches = pattern.findall(alert_str)
                if matches:
                    card_detections.append({
                        'card_type': card_type,
                        'alert_id': alert.get('id'),
                        'src_ip': alert.get('src_ip'),
                        'timestamp': alert.get('timestamp'),
                        'matched_data': [m[:4] + '****' + m[-4:] for m in matches[:3]]  # Masked
                    })
        
        if card_detections:
            violations.append({
                'requirement': '3.2',
                'severity': 'CRITICAL',
                'title': 'Cardholder Data Detected in Logs',
                'description': f'Found {len(card_detections)} instances of card data in system logs',
                'details': {
                    'detections': card_detections[:10],
                    'total_count': len(card_detections),
                    'affected_sources': list(set(d['src_ip'] for d in card_detections))
                },
                'risk': 'Storage of unencrypted cardholder data violates PCI-DSS',
                'remediation': 'Implement data masking, remove card data from logs immediately',
                'fine_estimate': '$500,000 - $5,000,000'
            })
        
        return violations
    
    def _check_firewall_rules(self) -> List[Dict]:
        """
        Check firewall configuration
        Requirement 1.1: Establish firewall and router configuration standards
        """
        violations = []
        
        # Check if firewall rules exist
        firewall_rules = self.redis.client.smembers('firewall_rules')
        
        if len(firewall_rules) == 0:
            violations.append({
                'requirement': '1.1',
                'severity': 'MEDIUM',
                'title': 'No Firewall Rules Configured',
                'description': 'No firewall rules found in configuration',
                'details': {
                    'rules_count': 0,
                    'recommendation': 'Configure firewall rules to restrict access to CDE'
                },
                'risk': 'Unauthorized access to cardholder data environment',
                'remediation': 'Implement firewall rules to restrict access to CDE',
                'fine_estimate': '$50,000 - $200,000'
            })
        
        return violations
    
    def _check_default_credentials(self) -> List[Dict]:
        """
        Check for default credentials usage
        Requirement 2.2: Develop configuration standards for all system components
        """
        violations = []
        
        # Check for default credential patterns in alerts
        alerts = self.redis.get_recent_alerts(500)
        default_cred_patterns = ['admin', 'password', 'default', 'root', 'guest', 'test']
        
        default_attempts = []
        for alert in alerts:
            alert_str = str(alert).lower()
            for pattern in default_cred_patterns:
                if pattern in alert_str:
                    default_attempts.append({
                        'pattern': pattern,
                        'src_ip': alert.get('src_ip'),
                        'timestamp': alert.get('timestamp')
                    })
        
        if default_attempts:
            violations.append({
                'requirement': '2.2',
                'severity': 'HIGH',
                'title': 'Default Credentials Usage Detected',
                'description': f'Found {len(default_attempts)} attempts using default credentials',
                'details': {
                    'attempts': default_attempts[:10],
                    'total_count': len(default_attempts)
                },
                'risk': 'Vulnerable to brute force attacks using default credentials',
                'remediation': 'Change all default credentials, enforce strong password policy',
                'fine_estimate': '$100,000 - $500,000'
            })
        
        return violations
    
    def _calculate_metrics(self) -> Dict:
        """
        Calculate compliance metrics
        
        Returns:
            Dict with compliance metrics
        """
        # Calculate encryption ratio
        encrypted = 0
        unencrypted = 0
        
        flow_keys = self.redis.client.keys("flow:*")
        for key in flow_keys:
            flow = self.redis.client.hgetall(key)
            port = int(flow.get('dst_port', 0))
            
            if port in [443, 993, 995, 465]:
                encrypted += 1
            elif port in [80, 21, 23, 25]:
                unencrypted += 1
        
        total = encrypted + unencrypted
        encryption_ratio = encrypted / total if total > 0 else 1.0
        
        # Get CDE access count
        cde_servers = self.asset_manager.get_assets_for_compliance('PCI_DSS') if self.asset_manager else []
        cde_access_count = 0
        
        for key in flow_keys:
            flow = self.redis.client.hgetall(key)
            if flow.get('dst_ip') in cde_servers:
                cde_access_count += 1
        
        return {
            'encryption_ratio': encryption_ratio,
            'encryption_compliant': encryption_ratio >= self.thresholds['min_encryption_ratio'],
            'cde_access_count': cde_access_count,
            'total_flows': len(flow_keys),
            'unencrypted_payment_traffic': self._count_unencrypted_payment_traffic(),
            'card_data_detections': self._count_card_data_detections()
        }
    
    def _calculate_compliance_score(self, violations: List[Dict], metrics: Dict) -> float:
        """
        Calculate overall compliance score (0-100)
        
        Args:
            violations: List of violations
            metrics: Compliance metrics
            
        Returns:
            Compliance score
        """
        score = 100.0
        
        # Deduct points for violations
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
        if metrics.get('encryption_ratio', 1.0) < self.thresholds['min_encryption_ratio']:
            score -= 20
        
        return max(0, score)
    
    def _get_recent_flows(self, hours: int = 1) -> List[Dict]:
        """Get flows from last X hours"""
        cutoff = datetime.now() - timedelta(hours=hours)
        flows = []
        
        flow_keys = self.redis.client.keys("flow:*")
        for key in flow_keys:
            flow = self.redis.client.hgetall(key)
            last_seen = flow.get('last_seen')
            if last_seen:
                try:
                    if datetime.fromisoformat(last_seen) > cutoff:
                        flows.append(flow)
                except:
                    pass
        
        return flows
    
    def _get_baseline_volume(self, ip: str) -> float:
        """Get baseline data volume for an IP from UEBA"""
        baseline = self.redis.client.get(f"ueba:baseline:{ip}")
        if baseline:
            try:
                data = json.loads(baseline)
                return data.get('statistical_profile', {}).get('bytes', {}).get('mean', 0)
            except:
                pass
        return 0
    
    def _count_unencrypted_payment_traffic(self) -> int:
        """Count unencrypted payment traffic"""
        count = 0
        flow_keys = self.redis.client.keys("flow:*")
        
        for key in flow_keys:
            flow = self.redis.client.hgetall(key)
            dst_ip = flow.get('dst_ip', '')
            dst_port = flow.get('dst_port', '')
            
            if dst_ip in self.payment_gateways and dst_port == '80':
                count += 1
        
        return count
    
    def _count_card_data_detections(self) -> int:
        """Count card data detections in alerts"""
        count = 0
        alerts = self.redis.get_recent_alerts(500)
        
        for alert in alerts:
            alert_str = str(alert)
            for pattern in self.card_patterns.values():
                if pattern.search(alert_str):
                    count += 1
                    break
        
        return count
    
    def get_violations_summary(self) -> Dict:
        """
        Get summary of PCI-DSS violations
        
        Returns:
            Summary dictionary
        """
        audit = self.audit()
        
        return {
            'total_violations': len(audit['violations']),
            'by_severity': {
                'CRITICAL': sum(1 for v in audit['violations'] if v.get('severity') == 'CRITICAL'),
                'HIGH': sum(1 for v in audit['violations'] if v.get('severity') == 'HIGH'),
                'MEDIUM': sum(1 for v in audit['violations'] if v.get('severity') == 'MEDIUM'),
                'LOW': sum(1 for v in audit['violations'] if v.get('severity') == 'LOW')
            },
            'by_requirement': {
                v.get('requirement', 'Unknown'): sum(1 for v2 in audit['violations'] if v2.get('requirement') == v.get('requirement'))
                for v in audit['violations']
            },
            'compliance_score': audit.get('compliance_score', 0),
            'status': audit['status']
        }