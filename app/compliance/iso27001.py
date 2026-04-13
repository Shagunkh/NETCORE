# app/compliance/iso27001.py
"""
ISO 27001 Compliance for Network NIDS
International Standard for Information Security Management
"""
import json
import re
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple

class ISO27001Compliance:
    """
    ISO 27001 Compliance Checker
    Monitors network traffic for ISO 27001 violations
    """
    
    # ISO 27001 Controls with descriptions
    CONTROLS = {
        # Annex A.5 - Information security policies
        'A.5.1.1': 'Policies for information security',
        'A.5.1.2': 'Review of the policies for information security',
        
        # Annex A.6 - Organization of information security
        'A.6.1.1': 'Information security roles and responsibilities',
        'A.6.1.2': 'Segregation of duties',
        'A.6.1.3': 'Contact with authorities',
        'A.6.1.4': 'Contact with special interest groups',
        'A.6.1.5': 'Information security in project management',
        
        # Annex A.7 - Human resource security
        'A.7.2.1': 'Termination or change of employment responsibilities',
        
        # Annex A.8 - Asset management
        'A.8.1.1': 'Inventory of assets',
        'A.8.1.2': 'Ownership of assets',
        'A.8.1.3': 'Acceptable use of assets',
        'A.8.2.1': 'Classification of information',
        'A.8.2.2': 'Labelling of information',
        'A.8.2.3': 'Handling of assets',
        
        # Annex A.9 - Access control
        'A.9.1.1': 'Access control policy',
        'A.9.1.2': 'Access to networks and network services',
        'A.9.2.1': 'User registration and de-registration',
        'A.9.2.2': 'User access provisioning',
        'A.9.2.3': 'Management of privileged access rights',
        'A.9.2.4': 'Management of secret authentication information of users',
        'A.9.2.5': 'Review of user access rights',
        'A.9.2.6': 'Removal or adjustment of access rights',
        'A.9.4.1': 'Information access restriction',
        'A.9.4.2': 'Secure log-on procedures',
        'A.9.4.3': 'Password management system',
        
        # Annex A.10 - Cryptography
        'A.10.1.1': 'Policy on use of cryptographic controls',
        'A.10.1.2': 'Key management',
        
        # Annex A.12 - Operations security
        'A.12.1.1': 'Documented operating procedures',
        'A.12.1.2': 'Change management',
        'A.12.1.3': 'Capacity management',
        'A.12.1.4': 'Separation of development, test and operational environments',
        'A.12.2.1': 'Controls against malware',
        'A.12.3.1': 'Information backup',
        'A.12.4.1': 'Event logging',
        'A.12.4.2': 'Protection of log information',
        'A.12.4.3': 'Administrator and operator logs',
        'A.12.4.4': 'Clock synchronization',
        'A.12.5.1': 'Installation of software on operational systems',
        'A.12.6.1': 'Management of technical vulnerabilities',
        'A.12.6.2': 'Restrictions on software installation',
        
        # Annex A.13 - Communications security
        'A.13.1.1': 'Network controls',
        'A.13.1.2': 'Security of network services',
        'A.13.1.3': 'Segregation in networks',
        'A.13.2.1': 'Information transfer policies and procedures',
        'A.13.2.2': 'Agreements on information transfer',
        'A.13.2.3': 'Electronic messaging',
        'A.13.2.4': 'Confidentiality or non-disclosure agreements',
        
        # Annex A.14 - System acquisition, development and maintenance
        'A.14.1.1': 'Information security requirements analysis and specification',
        'A.14.1.2': 'Securing application services on public networks',
        'A.14.1.3': 'Protecting application services transactions',
        'A.14.2.1': 'Secure development policy',
        'A.14.2.2': 'System change control procedures',
        'A.14.2.3': 'Technical review of applications after operating platform changes',
        'A.14.2.4': 'Restrictions on changes to software packages',
        'A.14.2.5': 'Secure system engineering principles',
        'A.14.2.6': 'Secure development environment',
        'A.14.2.7': 'Outsourced development',
        'A.14.2.8': 'System security testing',
        'A.14.3.1': 'Protection of test data',
        
        # Annex A.15 - Supplier relationships
        'A.15.1.1': 'Information security policy for supplier relationships',
        'A.15.1.2': 'Addressing security within supplier agreements',
        'A.15.1.3': 'Information and communication technology supply chain',
        'A.15.2.1': 'Monitoring and review of supplier services',
        'A.15.2.2': 'Managing changes to supplier services',
        
        # Annex A.16 - Information security incident management
        'A.16.1.1': 'Responsibilities and procedures',
        'A.16.1.2': 'Reporting information security events',
        'A.16.1.3': 'Reporting information security weaknesses',
        'A.16.1.4': 'Assessment of and decision on information security events',
        'A.16.1.5': 'Response to information security incidents',
        'A.16.1.6': 'Learning from information security incidents',
        'A.16.1.7': 'Collection of evidence',
        
        # Annex A.17 - Information security aspects of business continuity management
        'A.17.1.1': 'Planning information security continuity',
        'A.17.1.2': 'Implementing information security continuity',
        'A.17.1.3': 'Verify, review and evaluate information security continuity',
        'A.17.2.1': 'Availability of information processing facilities',
        
        # Annex A.18 - Compliance
        'A.18.1.1': 'Identification of applicable legislation and contractual requirements',
        'A.18.1.2': 'Intellectual property rights',
        'A.18.1.3': 'Protection of records',
        'A.18.1.4': 'Privacy and protection of personally identifiable information',
        'A.18.1.5': 'Regulation of cryptographic controls',
        'A.18.2.1': 'Independent review of information security',
        'A.18.2.2': 'Compliance with security policies and standards',
        'A.18.2.3': 'Technical compliance review'
    }
    
    def __init__(self, redis_client, asset_manager):
        """
        Initialize ISO 27001 Compliance Checker
        
        Args:
            redis_client: Redis client instance
            asset_manager: CriticalAssetManager instance
        """
        self.redis = redis_client
        self.asset_manager = asset_manager
        
        # ISO 27001 thresholds
        self.thresholds = {
            'min_encryption_ratio': 0.9,                    # 90% encrypted traffic
            'min_audit_events_per_hour': 50,                # Minimum audit events
            'max_failed_access_attempts': 5,                # Failed attempts before alert
            'vulnerability_scan_frequency_days': 30,        # Scan every 30 days
            'backup_frequency_hours': 24,                   # Backup every 24 hours
            'incident_response_hours': 48,                  # Respond within 48 hours
            'password_expiry_days': 90,                     # Password expires in 90 days
            'max_privileged_users': 10,                     # Maximum privileged users
            'network_segments_required': 3                  # Minimum network segments
        }
        
        print("   ✅ ISO 27001 Compliance Monitor: Ready")
        print("   ✅ Access Control Monitor: Active")
        print("   ✅ Operations Security Monitor: Active")
        print("   ✅ Incident Management Monitor: Active")
    
    def audit(self) -> Dict:
        """
        Run full ISO 27001 compliance audit
        
        Returns:
            Dict with compliance status and violations
        """
        violations = []
        
        # 1. A.12.4.1 - Check event logging
        event_logging = self._check_event_logging()
        if event_logging:
            violations.extend(event_logging)
        
        # 2. A.13.1.1 - Check network controls
        network_controls = self._check_network_controls()
        if network_controls:
            violations.extend(network_controls)
        
        # 3. A.9.4.1 - Check access restriction
        access_restriction = self._check_access_restriction()
        if access_restriction:
            violations.extend(access_restriction)
        
        # 4. A.10.1.1 - Check cryptographic controls
        crypto_controls = self._check_cryptographic_controls()
        if crypto_controls:
            violations.extend(crypto_controls)
        
        # 5. A.12.6.1 - Check vulnerability management
        vulnerability_mgmt = self._check_vulnerability_management()
        if vulnerability_mgmt:
            violations.extend(vulnerability_mgmt)
        
        # 6. A.12.3.1 - Check information backup
        backup = self._check_information_backup()
        if backup:
            violations.extend(backup)
        
        # 7. A.16.1.1 - Check incident management
        incident_mgmt = self._check_incident_management()
        if incident_mgmt:
            violations.extend(incident_mgmt)
        
        # 8. A.9.2.3 - Check privileged access rights
        privileged_access = self._check_privileged_access()
        if privileged_access:
            violations.extend(privileged_access)
        
        # 9. A.13.1.3 - Check network segregation
        network_segregation = self._check_network_segregation()
        if network_segregation:
            violations.extend(network_segregation)
        
        # 10. A.9.4.3 - Check password management
        password_mgmt = self._check_password_management()
        if password_mgmt:
            violations.extend(password_mgmt)
        
        # Calculate metrics
        metrics = self._calculate_metrics()
        
        return {
            'framework': 'ISO 27001',
            'status': 'COMPLIANT' if len(violations) == 0 else 'NON_COMPLIANT',
            'violations': violations,
            'metrics': metrics,
            'critical_assets': self.asset_manager.get_all_assets() if self.asset_manager else [],
            'last_audit': datetime.now().isoformat(),
            'compliance_score': self._calculate_compliance_score(violations, metrics)
        }
    
    def _check_event_logging(self) -> List[Dict]:
        """
        Check event logging
        A.12.4.1: Event logging
        A.12.4.2: Protection of log information
        A.12.4.3: Administrator and operator logs
        """
        violations = []
        
        # Check if audit logs exist
        recent_alerts = self.redis.get_recent_alerts(500)
        
        if len(recent_alerts) < self.thresholds['min_audit_events_per_hour']:
            violations.append({
                'control': 'A.12.4.1',
                'severity': 'HIGH',
                'title': 'Insufficient Event Logging',
                'description': f'Only {len(recent_alerts)} audit events found (expected {self.thresholds["min_audit_events_per_hour"]}+)',
                'details': {
                    'events_found': len(recent_alerts),
                    'expected_minimum': self.thresholds['min_audit_events_per_hour'],
                    'time_period': 'last hour'
                },
                'risk': 'Unable to detect and investigate security incidents',
                'remediation': 'Enable comprehensive audit logging for all systems',
                'requirement': 'Event logging must be enabled for all critical systems'
            })
        
        # Check if logs are protected
        if not self._check_log_protection():
            violations.append({
                'control': 'A.12.4.2',
                'severity': 'MEDIUM',
                'title': 'Inadequate Log Protection',
                'description': 'Audit logs are not adequately protected from unauthorized access',
                'details': {
                    'recommendation': 'Implement access controls and integrity monitoring for logs'
                },
                'risk': 'Log tampering or unauthorized access to audit trails',
                'remediation': 'Implement log integrity monitoring and access controls',
                'requirement': 'Logs must be protected from unauthorized access and modification'
            })
        
        # Check for administrator logs
        admin_logs = self._check_admin_logs()
        if not admin_logs:
            violations.append({
                'control': 'A.12.4.3',
                'severity': 'MEDIUM',
                'title': 'Missing Administrator Logs',
                'description': 'No dedicated logs for administrator activities found',
                'details': {
                    'recommendation': 'Enable logging for all administrator actions'
                },
                'risk': 'Unable to audit administrator activities',
                'remediation': 'Implement separate logging for administrator activities',
                'requirement': 'Administrator and operator activities must be logged'
            })
        
        return violations
    
    def _check_network_controls(self) -> List[Dict]:
        """
        Check network controls
        A.13.1.1: Network controls
        A.13.1.2: Security of network services
        """
        violations = []
        
        # Check if firewall rules exist
        firewall_rules = self.redis.client.smembers('firewall_rules')
        
        if len(firewall_rules) == 0:
            violations.append({
                'control': 'A.13.1.1',
                'severity': 'HIGH',
                'title': 'Missing Network Controls',
                'description': 'No firewall rules or network controls detected',
                'details': {
                    'rules_found': len(firewall_rules),
                    'recommendation': 'Implement firewall rules to control network traffic'
                },
                'risk': 'Unauthorized network access',
                'remediation': 'Implement and document network access controls',
                'requirement': 'Network controls must be implemented to secure information systems'
            })
        
        # Check for unauthorized network services
        unauthorized_services = self._detect_unauthorized_services()
        if unauthorized_services:
            violations.append({
                'control': 'A.13.1.2',
                'severity': 'MEDIUM',
                'title': 'Unauthorized Network Services',
                'description': f'Found {len(unauthorized_services)} unauthorized network services',
                'details': {
                    'services': unauthorized_services[:10],
                    'total_count': len(unauthorized_services)
                },
                'risk': 'Unauthorized services increase attack surface',
                'remediation': 'Disable unauthorized network services',
                'requirement': 'Only approved network services should be available'
            })
        
        return violations
    
    def _check_access_restriction(self) -> List[Dict]:
        """
        Check access restriction
        A.9.4.1: Information access restriction
        A.9.2.5: Review of user access rights
        """
        violations = []
        
        # Check for unauthorized access attempts
        failed_access = self._count_failed_access_attempts()
        
        if failed_access > self.thresholds['max_failed_access_attempts']:
            violations.append({
                'control': 'A.9.4.1',
                'severity': 'HIGH',
                'title': 'Excessive Failed Access Attempts',
                'description': f'Found {failed_access} failed access attempts (threshold: {self.thresholds["max_failed_access_attempts"]})',
                'details': {
                    'failed_attempts': failed_access,
                    'sources': self._get_failed_access_sources(),
                    'threshold': self.thresholds['max_failed_access_attempts']
                },
                'risk': 'Potential brute force attack or unauthorized access attempts',
                'remediation': 'Implement account lockout after 5 failed attempts',
                'requirement': 'Access to information must be restricted based on business requirements'
            })
        
        # Check if access rights are reviewed regularly
        last_review = self.redis.client.get('iso27001:access_review_last')
        if not last_review:
            violations.append({
                'control': 'A.9.2.5',
                'severity': 'MEDIUM',
                'title': 'Missing Access Rights Review',
                'description': 'No records of regular access rights reviews found',
                'details': {
                    'last_review': None,
                    'recommendation': 'Conduct quarterly reviews of user access rights'
                },
                'risk': 'Outdated or excessive access rights',
                'remediation': 'Implement quarterly access rights reviews',
                'requirement': 'User access rights must be reviewed at regular intervals'
            })
        
        return violations
    
    def _check_cryptographic_controls(self) -> List[Dict]:
        """
        Check cryptographic controls
        A.10.1.1: Policy on use of cryptographic controls
        A.10.1.2: Key management
        """
        violations = []
        
        # Check encryption ratio
        encryption_ratio = self._calculate_encryption_ratio()
        
        if encryption_ratio < self.thresholds['min_encryption_ratio']:
            violations.append({
                'control': 'A.10.1.1',
                'severity': 'HIGH',
                'title': 'Insufficient Cryptographic Controls',
                'description': f'Only {encryption_ratio*100:.1f}% of traffic is encrypted (requires {self.thresholds["min_encryption_ratio"]*100}%)',
                'details': {
                    'encryption_ratio': encryption_ratio,
                    'unencrypted_traffic': self._count_unencrypted_traffic(),
                    'recommendation': 'Implement TLS encryption for all sensitive traffic'
                },
                'risk': 'Data transmitted without encryption - potential interception',
                'remediation': 'Implement encryption policies and enforce TLS usage',
                'requirement': 'A policy on the use of cryptographic controls must be developed and implemented'
            })
        
        # Check key management
        if not self._check_key_management():
            violations.append({
                'control': 'A.10.1.2',
                'severity': 'MEDIUM',
                'title': 'Missing Key Management',
                'description': 'No evidence of cryptographic key management procedures',
                'details': {
                    'recommendation': 'Implement key management policy and procedures'
                },
                'risk': 'Improper key management could lead to encryption failures',
                'remediation': 'Implement key management procedures including generation, storage, and rotation',
                'requirement': 'Keys must be managed throughout their lifecycle'
            })
        
        return violations
    
    def _check_vulnerability_management(self) -> List[Dict]:
        """
        Check vulnerability management
        A.12.6.1: Management of technical vulnerabilities
        """
        violations = []
        
        # Check last vulnerability scan
        last_scan = self.redis.client.get('iso27001:last_vuln_scan')
        
        if not last_scan:
            violations.append({
                'control': 'A.12.6.1',
                'severity': 'HIGH',
                'title': 'Missing Vulnerability Scanning',
                'description': 'No vulnerability scans detected',
                'details': {
                    'last_scan': None,
                    'recommendation': f'Conduct vulnerability scans every {self.thresholds["vulnerability_scan_frequency_days"]} days'
                },
                'risk': 'Unknown vulnerabilities in systems',
                'remediation': 'Implement regular vulnerability scanning',
                'requirement': 'Technical vulnerabilities must be identified and managed'
            })
        else:
            # Check if scan is recent
            try:
                last_scan_date = datetime.fromisoformat(last_scan)
                days_since = (datetime.now() - last_scan_date).days
                
                if days_since > self.thresholds['vulnerability_scan_frequency_days']:
                    violations.append({
                        'control': 'A.12.6.1',
                        'severity': 'MEDIUM',
                        'title': 'Outdated Vulnerability Scan',
                        'description': f'Last vulnerability scan was {days_since} days ago',
                        'details': {
                            'days_since': days_since,
                            'threshold': self.thresholds['vulnerability_scan_frequency_days'],
                            'last_scan': last_scan
                        },
                        'risk': 'New vulnerabilities may have emerged',
                        'remediation': 'Conduct vulnerability scans at least monthly',
                        'requirement': 'Vulnerabilities must be managed on a regular basis'
                    })
            except:
                pass
        
        return violations
    
    def _check_information_backup(self) -> List[Dict]:
        """
        Check information backup
        A.12.3.1: Information backup
        """
        violations = []
        
        # Check last backup
        last_backup = self.redis.client.get('iso27001:last_backup')
        
        if not last_backup:
            violations.append({
                'control': 'A.12.3.1',
                'severity': 'HIGH',
                'title': 'Missing Backups',
                'description': 'No backup records found',
                'details': {
                    'last_backup': None,
                    'recommendation': 'Implement regular backups'
                },
                'risk': 'Data loss in case of system failure',
                'remediation': 'Implement automated backup procedures',
                'requirement': 'Backup copies of information must be maintained'
            })
        else:
            # Check if backup is recent
            try:
                last_backup_date = datetime.fromisoformat(last_backup)
                hours_since = (datetime.now() - last_backup_date).total_seconds() / 3600
                
                if hours_since > self.thresholds['backup_frequency_hours']:
                    violations.append({
                        'control': 'A.12.3.1',
                        'severity': 'MEDIUM',
                        'title': 'Outdated Backup',
                        'description': f'Last backup was {hours_since:.0f} hours ago',
                        'details': {
                            'hours_since': hours_since,
                            'threshold': self.thresholds['backup_frequency_hours'],
                            'last_backup': last_backup
                        },
                        'risk': 'Recent data may not be recoverable',
                        'remediation': 'Increase backup frequency to daily',
                        'requirement': 'Backups must be performed at regular intervals'
                    })
            except:
                pass
        
        return violations
    
    def _check_incident_management(self) -> List[Dict]:
        """
        Check incident management
        A.16.1.1: Responsibilities and procedures
        A.16.1.5: Response to information security incidents
        A.16.1.6: Learning from information security incidents
        """
        violations = []
        
        # Check incident response procedures
        incident_procedures = self.redis.client.get('iso27001:incident_procedures')
        
        if not incident_procedures:
            violations.append({
                'control': 'A.16.1.1',
                'severity': 'HIGH',
                'title': 'Missing Incident Response Procedures',
                'description': 'No documented incident response procedures found',
                'details': {
                    'recommendation': 'Develop and document incident response procedures'
                },
                'risk': 'Ineffective response to security incidents',
                'remediation': 'Create and implement incident response plan',
                'requirement': 'Management responsibilities and procedures must be established'
            })
        
        # Check incident response time
        incidents = self._get_recent_incidents()
        delayed_response = []
        
        for incident in incidents:
            response_time = self._get_incident_response_time(incident)
            if response_time > self.thresholds['incident_response_hours']:
                delayed_response.append(incident)
        
        if delayed_response:
            violations.append({
                'control': 'A.16.1.5',
                'severity': 'HIGH',
                'title': 'Delayed Incident Response',
                'description': f'Found {len(delayed_response)} incidents with delayed response (> {self.thresholds["incident_response_hours"]} hours)',
                'details': {
                    'delayed_incidents': delayed_response[:5],
                    'total_count': len(delayed_response),
                    'threshold': self.thresholds['incident_response_hours']
                },
                'risk': 'Incidents not addressed in a timely manner',
                'remediation': 'Improve incident response procedures and escalation',
                'requirement': 'Information security incidents must be responded to according to documented procedures'
            })
        
        # Check lessons learned
        lessons_learned = self.redis.client.get('iso27001:lessons_learned')
        
        if not lessons_learned and incidents:
            violations.append({
                'control': 'A.16.1.6',
                'severity': 'LOW',
                'title': 'Missing Lessons Learned Process',
                'description': 'No documented lessons learned from security incidents',
                'details': {
                    'recommendation': 'Document lessons learned after each incident'
                },
                'risk': 'Repeat incidents due to lack of learning',
                'remediation': 'Implement post-incident review process',
                'requirement': 'Knowledge gained from incidents must be used to improve controls'
            })
        
        return violations
    
    def _check_privileged_access(self) -> List[Dict]:
        """
        Check privileged access rights
        A.9.2.3: Management of privileged access rights
        """
        violations = []
        
        # Count privileged users
        privileged_users = self.redis.client.smembers('privileged_users')
        
        if len(privileged_users) > self.thresholds['max_privileged_users']:
            violations.append({
                'control': 'A.9.2.3',
                'severity': 'MEDIUM',
                'title': 'Excessive Privileged Users',
                'description': f'Found {len(privileged_users)} privileged users (recommended: {self.thresholds["max_privileged_users"]})',
                'details': {
                    'count': len(privileged_users),
                    'users': list(privileged_users)[:10],
                    'threshold': self.thresholds['max_privileged_users']
                },
                'risk': 'Increased risk of privilege abuse',
                'remediation': 'Review and reduce privileged access rights',
                'requirement': 'Privileged access rights must be restricted and managed'
            })
        
        return violations
    
    def _check_network_segregation(self) -> List[Dict]:
        """
        Check network segregation
        A.13.1.3: Segregation in networks
        """
        violations = []
        
        # Count network segments
        network_segments = self.redis.client.smembers('network_segments')
        
        if len(network_segments) < self.thresholds['network_segments_required']:
            violations.append({
                'control': 'A.13.1.3',
                'severity': 'HIGH',
                'title': 'Insufficient Network Segregation',
                'description': f'Only {len(network_segments)} network segments detected (recommended: {self.thresholds["network_segments_required"]})',
                'details': {
                    'segments': list(network_segments),
                    'count': len(network_segments),
                    'recommended': self.thresholds['network_segments_required']
                },
                'risk': 'Lateral movement between network segments',
                'remediation': 'Implement network segmentation to isolate sensitive systems',
                'requirement': 'Networks must be segregated to prevent unauthorized access'
            })
        
        return violations
    
    def _check_password_management(self) -> List[Dict]:
        """
        Check password management
        A.9.4.3: Password management system
        """
        violations = []
        
        # Check password policy
        password_policy = self.redis.client.get('password_policy')
        
        if not password_policy:
            violations.append({
                'control': 'A.9.4.3',
                'severity': 'MEDIUM',
                'title': 'Missing Password Policy',
                'description': 'No password management policy detected',
                'details': {
                    'recommendation': 'Implement password policy with complexity and expiry requirements'
                },
                'risk': 'Weak passwords may be used',
                'remediation': 'Develop and enforce password management policy',
                'requirement': 'Password management systems must be interactive and ensure quality passwords'
            })
        
        # Check password expiry
        password_expiry = self.redis.client.get('password_expiry_days')
        
        if password_expiry:
            try:
                expiry_days = int(password_expiry)
                if expiry_days > self.thresholds['password_expiry_days']:
                    violations.append({
                        'control': 'A.9.4.3',
                        'severity': 'LOW',
                        'title': 'Long Password Expiry',
                        'description': f'Password expiry set to {expiry_days} days (recommended: {self.thresholds["password_expiry_days"]})',
                        'details': {
                            'current': expiry_days,
                            'recommended': self.thresholds['password_expiry_days']
                        },
                        'risk': 'Increased risk of compromised passwords',
                        'remediation': 'Reduce password expiry to 90 days',
                        'requirement': 'Passwords should be changed at regular intervals'
                    })
            except:
                pass
        
        return violations
    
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
    
    def _check_log_protection(self) -> bool:
        """Check if logs are protected"""
        # Check if logs have integrity monitoring
        integrity_key = self.redis.client.get('log_integrity_monitoring')
        return integrity_key == 'enabled'
    
    def _check_admin_logs(self) -> bool:
        """Check if admin logs exist"""
        admin_logs = self.redis.client.lrange('admin_audit_logs', 0, 10)
        return len(admin_logs) > 0
    
    def _detect_unauthorized_services(self) -> List[Dict]:
        """Detect unauthorized network services"""
        unauthorized = []
        allowed_services = [80, 443, 22, 53, 123, 3306, 5432, 6379]
        
        flow_keys = self.redis.client.keys("flow:*")
        detected_ports = set()
        
        for key in flow_keys:
            flow = self.redis.client.hgetall(key)
            port = int(flow.get('dst_port', 0))
            if port not in allowed_services and port not in detected_ports:
                detected_ports.add(port)
                unauthorized.append({
                    'port': port,
                    'first_seen': flow.get('last_seen'),
                    'src_ip': flow.get('src_ip'),
                    'dst_ip': flow.get('dst_ip')
                })
        
        return unauthorized
    
    def _check_key_management(self) -> bool:
        """Check if key management is implemented"""
        key_policy = self.redis.client.get('key_management_policy')
        return key_policy is not None
    
    def _get_recent_incidents(self) -> List[Dict]:
        """Get recent security incidents"""
        alerts = self.redis.get_recent_alerts(100)
        return [a for a in alerts if a.get('threat_level') in ['HIGH', 'CRITICAL', 'ZERO-DAY']]
    
    def _get_incident_response_time(self, incident: Dict) -> float:
        """Calculate incident response time in hours"""
        incident_time = incident.get('timestamp')
        if incident_time:
            try:
                incident_dt = datetime.fromisoformat(incident_time)
                response_dt = self._get_response_time(incident)
                if response_dt:
                    return (response_dt - incident_dt).total_seconds() / 3600
            except:
                pass
        return 0
    
    def _get_response_time(self, incident: Dict) -> Optional[datetime]:
        """Get response time for incident"""
        # Check if there's a response logged
        response_key = f"incident_response:{incident.get('id')}"
        response_data = self.redis.client.get(response_key)
        if response_data:
            try:
                return datetime.fromisoformat(json.loads(response_data).get('response_time'))
            except:
                pass
        return None
    
    def _calculate_metrics(self) -> Dict:
        """Calculate ISO 27001 compliance metrics"""
        return {
            'encryption_ratio': self._calculate_encryption_ratio(),
            'encryption_compliant': self._calculate_encryption_ratio() >= self.thresholds['min_encryption_ratio'],
            'audit_events_per_hour': len(self.redis.get_recent_alerts(100)),
            'audit_compliant': len(self.redis.get_recent_alerts(100)) >= self.thresholds['min_audit_events_per_hour'],
            'failed_access_attempts': self._count_failed_access_attempts(),
            'privileged_users_count': len(self.redis.client.smembers('privileged_users')),
            'network_segments': len(self.redis.client.smembers('network_segments')),
            'backup_frequency_hours': self._get_backup_frequency(),
            'vulnerability_scan_frequency_days': self._get_vuln_scan_frequency(),
            'incident_response_time_hours': self._get_avg_response_time()
        }
    
    def _get_backup_frequency(self) -> float:
        """Get backup frequency in hours"""
        last_backup = self.redis.client.get('iso27001:last_backup')
        if last_backup:
            try:
                last_backup_date = datetime.fromisoformat(last_backup)
                return (datetime.now() - last_backup_date).total_seconds() / 3600
            except:
                pass
        return 0
    
    def _get_vuln_scan_frequency(self) -> float:
        """Get vulnerability scan frequency in days"""
        last_scan = self.redis.client.get('iso27001:last_vuln_scan')
        if last_scan:
            try:
                last_scan_date = datetime.fromisoformat(last_scan)
                return (datetime.now() - last_scan_date).days
            except:
                pass
        return 0
    
    def _get_avg_response_time(self) -> float:
        """Get average incident response time in hours"""
        incidents = self._get_recent_incidents()
        if not incidents:
            return 0
        
        total_time = 0
        count = 0
        
        for incident in incidents:
            response_time = self._get_incident_response_time(incident)
            if response_time > 0:
                total_time += response_time
                count += 1
        
        return total_time / count if count > 0 else 0
    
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
        if not metrics.get('encryption_compliant', False):
            score -= 15
        if not metrics.get('audit_compliant', False):
            score -= 10
        
        return max(0, score)
    
    def get_violations_summary(self) -> Dict:
        """Get summary of ISO 27001 violations"""
        audit = self.audit()
        
        return {
            'total_violations': len(audit['violations']),
            'by_control': {
                v.get('control', 'Unknown'): sum(1 for v2 in audit['violations'] if v2.get('control') == v.get('control'))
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
            'metrics': audit.get('metrics', {})
        }