"""
Dynamic trust scoring for zero-trust
"""
import json
import time
from typing import Dict, Tuple
from datetime import datetime, timedelta

class TrustScorer:
    def __init__(self, redis_client):
        self.redis = redis_client
        self.trust_thresholds = {
            'critical': 0.95,   # 95% trust required for critical assets
            'high': 0.85,
            'medium': 0.70,
            'low': 0.50
        }
        
    def calculate_trust_score(self, ip: str, context: Dict) -> float:
        """Calculate dynamic trust score based on multiple factors"""
        score = 1.0  # Start with perfect trust
        factors = []
        
        # Factor 1: Device compliance
        device_score, device_reason = self._check_device_compliance(ip)
        score *= device_score
        factors.append(('device', device_score, device_reason))
        
        # Factor 2: User behavior
        behavior_score, behavior_reason = self._check_user_behavior(ip)
        score *= behavior_score
        factors.append(('behavior', behavior_score, behavior_reason))
        
        # Factor 3: Location context
        location_score, location_reason = self._check_location_context(ip, context)
        score *= location_score
        factors.append(('location', location_score, location_reason))
        
        # Factor 4: Time of day
        time_score, time_reason = self._check_time_context(ip)
        score *= time_score
        factors.append(('time', time_score, time_reason))
        
        # Factor 5: Recent risk events
        risk_score, risk_reason = self._check_recent_risks(ip)
        score *= risk_score
        factors.append(('risk', risk_score, risk_reason))
        
        # Factor 6: Anomaly detection from NIDS
        anomaly_score = self._get_nids_anomaly_score(ip)
        score *= (1 - anomaly_score)
        factors.append(('anomaly', 1 - anomaly_score, f'NIDS score: {anomaly_score:.2f}'))
        
        # Store trust score
        self._store_trust_score(ip, score, factors)
        
        return max(0.0, min(1.0, score))
    
    def _check_device_compliance(self, ip: str) -> Tuple[float, str]:
        """Check if device meets security requirements"""
        device_id = self.redis.client.get(f"device_ip:{ip}")
        if not device_id:
            return 0.5, "Unknown device"
        
        device = self.redis.client.hgetall(f"device:{device_id}")
        
        # Check for compliance issues
        issues = []
        
        # Antivirus check
        av_status = self.redis.client.get(f"av_status:{ip}")
        if av_status != "active":
            issues.append("Antivirus not active")
        
        # Patch status
        patch_level = self.redis.client.get(f"patch_level:{ip}")
        if patch_level and int(patch_level) < 90:
            issues.append(f"Low patch level ({patch_level}%)")
        
        # OS version
        if device.get('os') and device['os'] == 'Windows':
            os_version = self.redis.client.get(f"os_version:{ip}")
            if os_version and '10' not in os_version:
                issues.append("Outdated OS")
        
        if issues:
            score = max(0.3, 1.0 - (len(issues) * 0.2))
            return score, f"Compliance issues: {', '.join(issues)}"
        
        return 1.0, "Device compliant"
    
    def _check_user_behavior(self, ip: str) -> Tuple[float, str]:
        """Analyze user behavior for anomalies"""
        # Get recent activity
        activity_key = f"activity:{ip}"
        activities = self.redis.client.lrange(activity_key, 0, 9)
        
        if not activities:
            return 0.6, "No historical behavior data"
        
        # Calculate baseline
        normal_hours = self.redis.client.get(f"baseline_hours:{ip}")
        if normal_hours:
            normal_hours = eval(normal_hours)
            current_hour = datetime.now().hour
            if current_hour not in normal_hours:
                return 0.7, f"Unusual access time (normal: {normal_hours})"
        
        # Check for unusual patterns
        unusual_count = 0
        for activity in activities:
            act = eval(activity) if isinstance(activity, str) else activity
            if act.get('unusual', False):
                unusual_count += 1
        
        if unusual_count >= 5:
            return 0.3, "Highly unusual behavior pattern"
        elif unusual_count >= 3:
            return 0.6, "Moderately unusual behavior"
        elif unusual_count >= 1:
            return 0.8, "Slightly unusual behavior"
        
        return 1.0, "Normal behavior"
    
    def _check_location_context(self, ip: str, context: Dict) -> Tuple[float, str]:
        """Check if location is expected"""
        # Get geolocation
        geo = self.redis.client.get(f"geo:{ip}")
        if not geo:
            return 0.8, "Unknown location"
        
        geo = eval(geo) if isinstance(geo, str) else geo
        country = geo.get('country', 'Unknown')
        
        # Check if country is in allowed list
        allowed_countries = self.redis.client.smembers("allowed_countries")
        if allowed_countries and country not in allowed_countries:
            return 0.3, f"Access from restricted country: {country}"
        
        # Check for VPN/TOR
        if geo.get('vpn', False):
            return 0.4, "VPN detected"
        if geo.get('tor', False):
            return 0.2, "TOR exit node detected"
        
        return 1.0, f"Location OK: {country}"
    
    def _check_time_context(self, ip: str) -> Tuple[float, str]:
        """Check if access time is normal"""
        current_hour = datetime.now().hour
        day = datetime.now().weekday()
        
        # Get business hours baseline
        is_weekend = day >= 5
        is_work_hours = 9 <= current_hour <= 17
        
        # Get user role
        role = self.redis.client.get(f"user_role:{ip}")
        
        if role == 'admin':
            # Admins can access anytime
            return 1.0, "Admin access"
        elif role == 'employee':
            if is_weekend and is_work_hours:
                return 0.9, "Weekend work hours"
            elif is_weekend:
                return 0.6, "Weekend access (unusual)"
            elif not is_work_hours:
                return 0.7, "After-hours access"
        elif role == 'service_account':
            # Service accounts might have 24/7 access
            return 1.0, "Service account"
        
        return 1.0, "Normal hours"
    
    def _check_recent_risks(self, ip: str) -> Tuple[float, str]:
        """Check for recent security events"""
        # Check alert count
        alert_count = self.redis.get_ip_alert_count(ip)
        
        if alert_count > 50:
            return 0.1, f"Extreme alert count: {alert_count}"
        elif alert_count > 20:
            return 0.3, f"High alert count: {alert_count}"
        elif alert_count > 10:
            return 0.5, f"Elevated alert count: {alert_count}"
        elif alert_count > 5:
            return 0.7, f"Some alerts: {alert_count}"
        
        # Check if IP is in blacklist
        if self.redis.is_ip_blacklisted(ip):
            return 0.0, "IP is blacklisted"
        
        return 1.0, "No recent risks"
    
    def _get_nids_anomaly_score(self, ip: str) -> float:
        """Get anomaly score from NIDS"""
        score = self.redis.get_cached_score(ip)
        return score if score else 0.0
    
    def _store_trust_score(self, ip: str, score: float, factors: list):
        """Store trust score in Redis"""
        data = {
            'score': score,
            'timestamp': datetime.now().isoformat(),
            'factors': factors,
            'level': self._get_trust_level(score)
        }
        
        key = f"trust_score:{ip}"
        self.redis.client.setex(key, 86400, json.dumps(data))  # 24 hours
        
        # Store historical scores
        self.redis.client.lpush(f"trust_history:{ip}", json.dumps(data))
        self.redis.client.ltrim(f"trust_history:{ip}", 0, 99)
    
    def _get_trust_level(self, score: float) -> str:
        """Get human-readable trust level"""
        if score >= self.trust_thresholds['critical']:
            return 'CRITICAL'
        elif score >= self.trust_thresholds['high']:
            return 'HIGH'
        elif score >= self.trust_thresholds['medium']:
            return 'MEDIUM'
        elif score >= self.trust_thresholds['low']:
            return 'LOW'
        else:
            return 'UNTRUSTED'
    
    def get_trust_status(self, ip: str) -> Dict:
        """Get current trust status for IP"""
        data = self.redis.client.get(f"trust_score:{ip}")
        if data:
            return json.loads(data)
        
        return {
            'score': 0.5,
            'level': 'UNKNOWN',
            'timestamp': datetime.now().isoformat(),
            'message': 'No trust data available'
        }
    
    def enforce_trust_level(self, ip: str, required_level: str = 'MEDIUM') -> bool:
        """Enforce minimum trust level for access"""
        trust = self.get_trust_status(ip)
        
        thresholds = {
            'CRITICAL': 0.95,
            'HIGH': 0.85,
            'MEDIUM': 0.70,
            'LOW': 0.50
        }
        
        required_score = thresholds.get(required_level, 0.5)
        
        return trust['score'] >= required_score