# app/phase2/mitre_mapper.py
"""
MITRE ATT&CK Framework Integration
Maps security alerts to MITRE ATT&CK tactics, techniques, and procedures (TTPs)
"""
import json
from typing import Dict, List, Optional
from datetime import datetime

class MITREMapper:
    """Map security alerts to MITRE ATT&CK framework"""
    
    # MITRE ATT&CK Tactics (Enterprise)
    TACTICS = {
        'TA0001': 'Initial Access',
        'TA0002': 'Execution',
        'TA0003': 'Persistence',
        'TA0004': 'Privilege Escalation',
        'TA0005': 'Defense Evasion',
        'TA0006': 'Credential Access',
        'TA0007': 'Discovery',
        'TA0008': 'Lateral Movement',
        'TA0009': 'Collection',
        'TA0010': 'Exfiltration',
        'TA0011': 'Command and Control'
    }
    
    # Technique mapping based on alert types
    TECHNIQUE_MAPPING = {
        # Initial Access
        'brute_force': {
            'technique_id': 'T1110',
            'technique_name': 'Brute Force',
            'tactic': 'TA0006',
            'description': 'Adversaries may use brute force techniques to gain access to accounts',
            'platforms': ['Windows', 'Linux', 'macOS'],
            'data_sources': ['Authentication logs', 'Network traffic']
        },
        'port_scan': {
            'technique_id': 'T1046',
            'technique_name': 'Network Service Scanning',
            'tactic': 'TA0007',
            'description': 'Adversaries may attempt to get a listing of services running on remote hosts',
            'platforms': ['Network'],
            'data_sources': ['Network traffic']
        },
        'sql_injection': {
            'technique_id': 'T1190',
            'technique_name': 'Exploit Public-Facing Application',
            'tactic': 'TA0001',
            'description': 'Adversaries may exploit a vulnerability in an internet-facing application',
            'platforms': ['Web applications'],
            'data_sources': ['Web logs', 'Network traffic']
        },
        'data_exfiltration': {
            'technique_id': 'T1048',
            'technique_name': 'Exfiltration Over Alternative Protocol',
            'tactic': 'TA0010',
            'description': 'Adversaries may steal data by exfiltrating it over a different protocol',
            'platforms': ['Network'],
            'data_sources': ['Network traffic']
        },
        'dns_tunneling': {
            'technique_id': 'T1572',
            'technique_name': 'Protocol Tunneling',
            'tactic': 'TA0010',
            'description': 'Adversaries may tunnel network communications to bypass defenses',
            'platforms': ['Network'],
            'data_sources': ['DNS logs', 'Network traffic']
        },
        'c2_beacon': {
            'technique_id': 'T1071',
            'technique_name': 'Application Layer Protocol',
            'tactic': 'TA0011',
            'description': 'Adversaries may use application layer protocols to communicate',
            'platforms': ['Network'],
            'data_sources': ['Network traffic']
        },
        'lateral_move': {
            'technique_id': 'T1021',
            'technique_name': 'Remote Services',
            'tactic': 'TA0008',
            'description': 'Adversaries may use remote services to move laterally',
            'platforms': ['Windows', 'Linux', 'macOS'],
            'data_sources': ['Authentication logs']
        },
        'credential_dump': {
            'technique_id': 'T1003',
            'technique_name': 'Credential Dumping',
            'tactic': 'TA0006',
            'description': 'Adversaries may attempt to dump credentials from system memory',
            'platforms': ['Windows', 'Linux'],
            'data_sources': ['Process monitoring', 'API monitoring']
        },
        'web_shell': {
            'technique_id': 'T1505',
            'technique_name': 'Server Software Component',
            'tactic': 'TA0003',
            'description': 'Adversaries may abuse server software to establish persistence',
            'platforms': ['Web servers'],
            'data_sources': ['Web logs', 'File monitoring']
        },
        'sudo_attempt': {
            'technique_id': 'T1548',
            'technique_name': 'Abuse Elevation Control Mechanism',
            'tactic': 'TA0004',
            'description': 'Adversaries may abuse elevation control mechanisms to escalate privileges',
            'platforms': ['Linux', 'macOS'],
            'data_sources': ['Authentication logs']
        },
        'encrypted_traffic': {
            'technique_id': 'T1573',
            'technique_name': 'Encrypted Channel',
            'tactic': 'TA0011',
            'description': 'Adversaries may employ encryption to hide command and control traffic',
            'platforms': ['Network'],
            'data_sources': ['Network traffic', 'SSL/TLS inspection']
        },
        
        # Default mapping
        'default': {
            'technique_id': 'T1595',
            'technique_name': 'Active Scanning',
            'tactic': 'TA0007',
            'description': 'Adversaries may execute active reconnaissance scans',
            'platforms': ['Network'],
            'data_sources': ['Network traffic']
        }
    }
    
    # Kill chain phase mapping
    KILL_CHAIN_PHASES = {
        'TA0001': 'Reconnaissance',
        'TA0002': 'Weaponization',
        'TA0003': 'Delivery',
        'TA0004': 'Exploitation',
        'TA0005': 'Installation',
        'TA0006': 'Command & Control',
        'TA0007': 'Actions on Objectives',
        'TA0008': 'Actions on Objectives',
        'TA0009': 'Actions on Objectives',
        'TA0010': 'Actions on Objectives',
        'TA0011': 'Command & Control'
    }
    
    def __init__(self, redis_client):
        self.redis = redis_client
        self.mitre_data = self._load_mitre_data()
    
    def _load_mitre_data(self):
        """Load MITRE ATT&CK data from Redis or default"""
        try:
            data = self.redis.client.get('mitre_attack_data')
            if data:
                return json.loads(data)
        except:
            pass
        return self.TECHNIQUE_MAPPING
    
    def map_alert(self, alert: Dict) -> Dict:
        """
        Map alert to MITRE ATT&CK technique
        Returns enriched alert with MITRE context
        """
        enriched = alert.copy()
        
        # Determine alert type
        alert_type = self._determine_alert_type(alert)
        
        # Get MITRE mapping
        mapping = self.TECHNIQUE_MAPPING.get(alert_type, self.TECHNIQUE_MAPPING['default'])
        
        # Add MITRE fields
        enriched['mitre_technique_id'] = mapping['technique_id']
        enriched['mitre_technique_name'] = mapping['technique_name']
        enriched['mitre_tactic_id'] = mapping['tactic']
        enriched['mitre_tactic_name'] = self.TACTICS.get(mapping['tactic'], 'Unknown')
        enriched['mitre_description'] = mapping['description']
        enriched['mitre_platforms'] = mapping.get('platforms', [])
        enriched['mitre_data_sources'] = mapping.get('data_sources', [])
        
        # Add kill chain phase
        enriched['kill_chain_phase'] = self.KILL_CHAIN_PHASES.get(mapping['tactic'], 'Unknown')
        
        # Add confidence score based on match quality
        if alert_type != 'default':
            enriched['mitre_confidence'] = 0.85
        else:
            enriched['mitre_confidence'] = 0.60
        
        return enriched
    
    def _determine_alert_type(self, alert: Dict) -> str:
        """Determine alert type based on alert content"""
        # Check threat level and anomaly score
        threat_level = alert.get('threat_level', '')
        score = alert.get('anomaly_score', 0)
        
        # Check for specific indicators
        src_port = alert.get('src_port', 0)
        dst_port = alert.get('dst_port', 0)
        
        # Brute force detection
        if 'brute' in threat_level.lower() or 'force' in threat_level.lower():
            return 'brute_force'
        
        # Port scan detection
        if score > 0.7 and src_port == 0:
            return 'port_scan'
        
        # Data exfiltration
        if 'exfil' in threat_level.lower() or score > 0.85:
            return 'data_exfiltration'
        
        # DNS tunneling
        if dst_port == 53 and score > 0.7:
            return 'dns_tunneling'
        
        # C2 beacon
        if score > 0.8 and dst_port in [443, 80, 53]:
            return 'c2_beacon'
        
        # Lateral movement
        if alert.get('dl_enhanced', False) and score > 0.75:
            return 'lateral_move'
        
        # Credential dumping
        if 'credential' in threat_level.lower() or 'dump' in threat_level.lower():
            return 'credential_dump'
        
        # Web shell
        if dst_port == 80 or dst_port == 443:
            return 'web_shell'
        
        return 'default'
    
    def get_technique_stats(self, hours: int = 24) -> Dict:
        """Get statistics on techniques detected"""
        stats = {}
        
        # Get recent alerts from Redis
        alerts = self.redis.get_recent_alerts(500)
        
        for alert in alerts:
            technique = alert.get('mitre_technique_id', 'Unknown')
            if technique not in stats:
                stats[technique] = {
                    'count': 0,
                    'technique_name': alert.get('mitre_technique_name', technique),
                    'tactic': alert.get('mitre_tactic_name', 'Unknown'),
                    'tactic_id': alert.get('mitre_tactic_id', 'Unknown')
                }
            stats[technique]['count'] += 1
        
        # Sort by count
        return dict(sorted(stats.items(), key=lambda x: x[1]['count'], reverse=True))
    
    def get_tactic_matrix(self) -> Dict:
        """Get MITRE ATT&CK matrix with counts"""
        matrix = {}
        
        # Initialize matrix with all tactics
        for tactic_id, tactic_name in self.TACTICS.items():
            matrix[tactic_id] = {
                'id': tactic_id,
                'name': tactic_name,
                'techniques': {},
                'total_count': 0
            }
        
        # Count techniques per tactic
        alerts = self.redis.get_recent_alerts(1000)
        for alert in alerts:
            tactic_id = alert.get('mitre_tactic_id', 'TA0007')
            technique_id = alert.get('mitre_technique_id', 'T1595')
            
            if technique_id not in matrix[tactic_id]['techniques']:
                matrix[tactic_id]['techniques'][technique_id] = {
                    'id': technique_id,
                    'name': alert.get('mitre_technique_name', technique_id),
                    'count': 0
                }
            matrix[tactic_id]['techniques'][technique_id]['count'] += 1
            matrix[tactic_id]['total_count'] += 1
        
        return matrix
    
    def get_attack_pattern_summary(self) -> Dict:
        """Get summary of detected attack patterns"""
        alerts = self.redis.get_recent_alerts(1000)
        
        summary = {
            'total_alerts': len(alerts),
            'top_techniques': [],
            'tactics_distribution': {},
            'kill_chain_progress': {},
            'mitre_coverage': {
                'techniques_detected': len(set(a.get('mitre_technique_id', '') for a in alerts)),
                'tactics_detected': len(set(a.get('mitre_tactic_id', '') for a in alerts))
            }
        }
        
        # Count techniques
        technique_counts = {}
        tactic_counts = {}
        kill_chain_counts = {}
        
        for alert in alerts:
            technique = alert.get('mitre_technique_id', 'Unknown')
            tactic = alert.get('mitre_tactic_id', 'Unknown')
            kill_phase = alert.get('kill_chain_phase', 'Unknown')
            
            technique_counts[technique] = technique_counts.get(technique, 0) + 1
            tactic_counts[tactic] = tactic_counts.get(tactic, 0) + 1
            kill_chain_counts[kill_phase] = kill_chain_counts.get(kill_phase, 0) + 1
        
        # Top 10 techniques
        summary['top_techniques'] = sorted(
            [{'technique_id': k, 'count': v} for k, v in technique_counts.items()],
            key=lambda x: x['count'], reverse=True
        )[:10]
        
        # Tactics distribution
        summary['tactics_distribution'] = {
            self.TACTICS.get(tactic_id, tactic_id): count
            for tactic_id, count in tactic_counts.items()
        }
        
        # Kill chain progress
        summary['kill_chain_progress'] = kill_chain_counts
        
        return summary