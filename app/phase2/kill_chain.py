# app/phase2/kill_chain.py
"""
Cyber Kill Chain Tracking
Tracks attacker progression through the kill chain
"""
import json
from typing import Dict, List
from datetime import datetime, timedelta

class KillChainTracker:
    """Track and visualize attacker progression through kill chain"""
    
    KILL_CHAIN_PHASES = [
        'Reconnaissance',
        'Weaponization',
        'Delivery',
        'Exploitation',
        'Installation',
        'Command & Control',
        'Actions on Objectives'
    ]
    
    def __init__(self, redis_client):
        self.redis = redis_client
    
    def track_attacker(self, src_ip: str) -> Dict:
        """Track attacker progression through kill chain"""
        # Get all alerts from this IP
        alerts = self._get_ip_alerts(src_ip)
        
        if not alerts:
            return {
                'ip': src_ip,
                'current_phase': 'Unknown',
                'completed_phases': [],
                'next_predicted_phase': None
            }
        
        # Determine phases completed
        completed_phases = []
        for phase in self.KILL_CHAIN_PHASES:
            if self._has_phase(alerts, phase):
                completed_phases.append(phase)
        
        # Determine current phase
        current_phase = completed_phases[-1] if completed_phases else 'Reconnaissance'
        
        # Predict next phase
        next_phase = self._predict_next_phase(current_phase)
        
        return {
            'ip': src_ip,
            'current_phase': current_phase,
            'completed_phases': completed_phases,
            'next_predicted_phase': next_phase,
            'progression_percentage': (len(completed_phases) / len(self.KILL_CHAIN_PHASES)) * 100,
            'alerts_count': len(alerts),
            'timeline': self._build_timeline(alerts)
        }
    
    def _has_phase(self, alerts: List[Dict], phase: str) -> bool:
        """Check if any alert belongs to given kill chain phase"""
        for alert in alerts:
            if alert.get('kill_chain_phase') == phase:
                return True
        return False
    
    def _predict_next_phase(self, current_phase: str) -> str:
        """Predict next kill chain phase"""
        try:
            current_index = self.KILL_CHAIN_PHASES.index(current_phase)
            if current_index + 1 < len(self.KILL_CHAIN_PHASES):
                return self.KILL_CHAIN_PHASES[current_index + 1]
        except ValueError:
            pass
        return None
    
    def _get_ip_alerts(self, src_ip: str) -> List[Dict]:
        """Get all alerts for a specific IP"""
        alerts = self.redis.get_recent_alerts(500)
        return [a for a in alerts if a.get('src_ip') == src_ip]
    
    def _build_timeline(self, alerts: List[Dict]) -> List[Dict]:
        """Build attack timeline"""
        timeline = []
        for alert in alerts:
            timeline.append({
                'timestamp': alert.get('timestamp'),
                'threat_level': alert.get('threat_level'),
                'mitre_technique': alert.get('mitre_technique_name'),
                'kill_chain_phase': alert.get('kill_chain_phase'),
                'destination': f"{alert.get('dst_ip')}:{alert.get('dst_port')}"
            })
        return sorted(timeline, key=lambda x: x['timestamp'])
    
    def get_active_campaigns(self) -> List[Dict]:
        """Get active attack campaigns"""
        campaigns = []
        
        # Group alerts by source IP
        alerts = self.redis.get_recent_alerts(1000)
        ip_groups = {}
        
        for alert in alerts:
            src_ip = alert.get('src_ip')
            if src_ip not in ip_groups:
                ip_groups[src_ip] = []
            ip_groups[src_ip].append(alert)
        
        # Analyze each IP's activity
        for src_ip, ip_alerts in ip_groups.items():
            if len(ip_alerts) >= 3:  # More than 3 alerts indicates campaign
                campaigns.append(self.track_attacker(src_ip))
        
        # Sort by progression percentage
        campaigns.sort(key=lambda x: x['progression_percentage'], reverse=True)
        
        return campaigns