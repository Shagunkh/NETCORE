# app/phase2/anomaly_scorer.py
"""
UEBA Anomaly Detection Engine
Detects behavioral anomalies against IP/device baselines
"""
import json
import numpy as np
from datetime import datetime
from typing import Dict, List, Tuple
from collections import defaultdict

class AnomalyScorer:
    """Score behavioral anomalies against IP/device baselines"""
    
    def __init__(self, redis_client, user_baseline):
        self.redis = redis_client
        self.user_baseline = user_baseline
        
    def detect_anomalies(self, user_id: str, current_activity: Dict) -> Dict:
        """Detect anomalies in current activity"""
        
        baseline = self.user_baseline.get_baseline(user_id)
        
        if not baseline:
            return {
                'user_id': user_id,
                'anomaly_score': 0.3,
                'anomalies': [{'type': 'no_baseline', 'details': ['Insufficient data for baseline'], 'score': 0.3}],
                'status': 'no_baseline',
                'requires_investigation': False
            }
        
        anomalies = []
        total_score = 0
        
        # 1. Time anomaly (active hours)
        time_anomaly = self._check_time_anomaly(baseline, current_activity)
        if time_anomaly['score'] > 0:
            anomalies.append(time_anomaly)
            total_score += time_anomaly['score']
            print(f"   ⏰ Time anomaly: {time_anomaly['details'][0]}")
        
        # 2. Data volume anomaly
        volume_anomaly = self._check_data_volume_anomaly(baseline, current_activity)
        if volume_anomaly['score'] > 0:
            anomalies.append(volume_anomaly)
            total_score += volume_anomaly['score']
            print(f"   📊 Volume anomaly: {volume_anomaly['details'][0]}")
        
        # 3. Destination anomaly
        dest_anomaly = self._check_destination_anomaly(baseline, current_activity)
        if dest_anomaly['score'] > 0:
            anomalies.append(dest_anomaly)
            total_score += dest_anomaly['score']
            print(f"   🎯 Destination anomaly: {dest_anomaly['details'][0]}")
        
        # 4. Port anomaly
        port_anomaly = self._check_port_anomaly(baseline, current_activity)
        if port_anomaly['score'] > 0:
            anomalies.append(port_anomaly)
            total_score += port_anomaly['score']
            print(f"   🔌 Port anomaly: {port_anomaly['details'][0]}")
        
        # 5. Weekly pattern anomaly
        weekly_anomaly = self._check_weekly_pattern_anomaly(baseline, current_activity)
        if weekly_anomaly['score'] > 0:
            anomalies.append(weekly_anomaly)
            total_score += weekly_anomaly['score']
            print(f"   📅 Weekly anomaly: {weekly_anomaly['details'][0]}")
        
        # Calculate final anomaly score (0-1)
        if total_score > 0:
            final_score = min(1.0, total_score / 5)
        else:
            final_score = 0.1
        
        # Store anomaly detection result
        result = {
            'user_id': user_id,
            'timestamp': datetime.now().isoformat(),
            'anomaly_score': final_score,
            'anomalies': anomalies,
            'severity': self._get_severity(final_score),
            'requires_investigation': final_score > 0.4
        }
        
        # Store in Redis
        self.redis.client.lpush(f"ueba:anomalies:{user_id}", json.dumps(result))
        self.redis.client.ltrim(f"ueba:anomalies:{user_id}", 0, 99)
        
        # Also store in global list
        self.redis.client.lpush('ueba_all_anomalies', json.dumps(result))
        self.redis.client.ltrim('ueba_all_anomalies', 0, 999)
        
        # Update risk score
        self.redis.client.setex(f"ueba:risk:{user_id}", 3600, json.dumps({
            'score': final_score,
            'level': result['severity'],
            'timestamp': result['timestamp']
        }))
        
        return result
    
    def _check_time_anomaly(self, baseline: Dict, activity: Dict) -> Dict:
        """Check for time-based anomalies (active hours)"""
        timestamp = activity.get('timestamp')
        if not timestamp:
            return {'type': 'time', 'score': 0, 'details': []}
        
        try:
            hour = datetime.fromisoformat(timestamp).hour
        except:
            return {'type': 'time', 'score': 0, 'details': []}
        
        # Try multiple possible field names for active hours
        typical_hours = []
        
        # Try active_hours (from user_baseline)
        active_hours = baseline.get('active_hours', {})
        if active_hours:
            typical_hours = active_hours.get('typical_hours', [])
        
        # Try login_times as fallback
        if not typical_hours:
            login_times = baseline.get('login_times', {})
            typical_hours = login_times.get('typical_hours', [])
        
        # Try peak_hours as fallback
        if not typical_hours:
            peak_hours = baseline.get('peak_hours', [])
            typical_hours = peak_hours
        
        if typical_hours and hour not in typical_hours:
            return {
                'type': 'time',
                'score': 0.7,
                'details': [f'Device active at unusual hour: {hour}:00 (typical: {typical_hours})'],
                'severity': 'MEDIUM'
            }
        
        return {'type': 'time', 'score': 0, 'details': []}
    
    def _check_location_anomaly(self, baseline: Dict, activity: Dict) -> Dict:
        """Check for location-based anomalies (geo IP changes)"""
        # This is less relevant for IP-based detection, return 0
        return {'type': 'location', 'score': 0, 'details': []}
    
    def _check_data_volume_anomaly(self, baseline: Dict, activity: Dict) -> Dict:
        """Check for data volume anomalies"""
        bytes_transferred = activity.get('bytes', activity.get('byte_count', 0))
        
        # Try multiple possible field names for volume profile
        data_profile = baseline.get('statistical_profile', {}).get('bytes', {})
        
        # Fallback to data_volume if statistical_profile not found
        if not data_profile:
            data_volume = baseline.get('data_volume', {})
            if data_volume:
                data_profile = {
                    'mean': data_volume.get('avg', 0),
                    'std': data_volume.get('std', 1)
                }
        
        mean = data_profile.get('mean', 0)
        std = data_profile.get('std', 1)
        
        if mean > 0:
            z_score = (bytes_transferred - mean) / max(std, 1)
            
            if z_score > 3:
                return {
                    'type': 'data_volume',
                    'score': min(1.0, 0.5 + (z_score - 3) * 0.1),
                    'details': [f'Unusual data transfer: {bytes_transferred:,} bytes (typical: {mean:,.0f} bytes, z-score: {z_score:.1f})'],
                    'severity': 'HIGH' if z_score > 5 else 'MEDIUM'
                }
        
        return {'type': 'data_volume', 'score': 0, 'details': []}
    
    def _check_destination_anomaly(self, baseline: Dict, activity: Dict) -> Dict:
        """Check for destination anomalies"""
        dst_ip = activity.get('dst_ip', '')
        
        # Try multiple possible field names for frequent destinations
        frequent_dests = []
        
        # Try frequent_destinations
        freq_dest_data = baseline.get('frequent_destinations', {})
        if freq_dest_data:
            top_dests = freq_dest_data.get('top_destinations', [])
            frequent_dests = [d['ip'] for d in top_dests if isinstance(d, dict)]
        
        # Try connection_patterns
        if not frequent_dests:
            conn_patterns = baseline.get('connection_patterns', {})
            frequent_dests = list(conn_patterns.get('frequent_destinations', {}).keys())
        
        # Try accessed_resources
        if not frequent_dests:
            accessed = baseline.get('accessed_resources', {})
            frequent_dests = list(accessed.get('frequent_resources', {}).keys())
        
        if frequent_dests and dst_ip and dst_ip not in frequent_dests:
            return {
                'type': 'destination',
                'score': 0.6,
                'details': [f'Connection to unusual destination: {dst_ip} (normal destinations: {frequent_dests[:3]})'],
                'severity': 'MEDIUM'
            }
        
        return {'type': 'destination', 'score': 0, 'details': []}
    
    def _check_port_anomaly(self, baseline: Dict, activity: Dict) -> Dict:
        """Check for port anomalies"""
        dst_port = activity.get('dst_port', 0)
        
        # Try multiple possible field names for frequent ports
        frequent_ports = []
        
        # Try frequent_ports
        freq_port_data = baseline.get('frequent_ports', {})
        if freq_port_data:
            top_ports = freq_port_data.get('top_ports', [])
            frequent_ports = [p['port'] for p in top_ports if isinstance(p, dict)]
        
        # Try connection_patterns
        if not frequent_ports:
            conn_patterns = baseline.get('connection_patterns', {})
            frequent_ports = list(conn_patterns.get('frequent_ports', {}).keys())
            # Convert to int if they're strings
            frequent_ports = [int(p) for p in frequent_ports if p and str(p).isdigit()]
        
        # Common safe ports
        safe_ports = [80, 443, 53, 22, 123, 8080]
        
        if frequent_ports and dst_port and dst_port not in frequent_ports and dst_port not in safe_ports:
            return {
                'type': 'port',
                'score': 0.5,
                'details': [f'Connection to unusual port: {dst_port} (normal ports: {frequent_ports[:5]})'],
                'severity': 'LOW'
            }
        
        return {'type': 'port', 'score': 0, 'details': []}
    
    def _check_weekly_pattern_anomaly(self, baseline: Dict, activity: Dict) -> Dict:
        """Check for weekly pattern anomalies"""
        timestamp = activity.get('timestamp')
        if not timestamp:
            return {'type': 'weekly', 'score': 0, 'details': []}
        
        try:
            weekday = datetime.fromisoformat(timestamp).weekday()
        except:
            return {'type': 'weekly', 'score': 0, 'details': []}
        
        # Try multiple possible field names for weekly patterns
        typical_days = []
        
        # Try weekly_pattern
        weekly_pattern = baseline.get('weekly_pattern', {})
        typical_days = weekly_pattern.get('typical_days', [])
        
        # Try active_hours day distribution
        if not typical_days:
            active_hours = baseline.get('active_hours', {})
            day_dist = active_hours.get('day_distribution', {})
            if day_dist:
                total = sum(day_dist.values())
                typical_days = [int(d) for d, count in day_dist.items() 
                               if count / total > 0.1]
        
        # Try login_times day distribution
        if not typical_days:
            login_times = baseline.get('login_times', {})
            day_dist = login_times.get('day_distribution', {})
            if day_dist:
                total = sum(day_dist.values())
                typical_days = [int(d) for d, count in day_dist.items() 
                               if count / total > 0.1]
        
        if typical_days and weekday not in typical_days:
            return {
                'type': 'weekly',
                'score': 0.4,
                'details': [f'Device active on unusual day: {self._get_day_name(weekday)} (typical: {[self._get_day_name(d) for d in typical_days]})'],
                'severity': 'LOW'
            }
        
        return {'type': 'weekly', 'score': 0, 'details': []}
    
    def _get_day_name(self, weekday: int) -> str:
        """Get day name from weekday number"""
        days = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday']
        return days[weekday] if 0 <= weekday < 7 else 'Unknown'
    
    def _get_severity(self, score: float) -> str:
        """Get severity based on anomaly score"""
        if score >= 0.8:
            return 'CRITICAL'
        elif score >= 0.6:
            return 'HIGH'
        elif score >= 0.4:
            return 'MEDIUM'
        elif score >= 0.2:
            return 'LOW'
        return 'INFO'
    
    def get_user_risk_score(self, user_id: str) -> Dict:
        """Get overall risk score for a user"""
        anomalies = self.redis.client.lrange(f"ueba:anomalies:{user_id}", 0, 99)
        
        if not anomalies:
            return {
                'user_id': user_id,
                'risk_score': 0,
                'risk_level': 'LOW',
                'anomaly_count': 0
            }
        
        scores = []
        for a in anomalies:
            try:
                data = json.loads(a)
                scores.append(data.get('anomaly_score', 0))
            except:
                continue
        
        recent_scores = scores[:10]  # Last 10 anomalies
        
        avg_score = np.mean(recent_scores) if recent_scores else 0
        
        risk_level = 'LOW'
        if avg_score >= 0.7:
            risk_level = 'CRITICAL'
        elif avg_score >= 0.5:
            risk_level = 'HIGH'
        elif avg_score >= 0.3:
            risk_level = 'MEDIUM'
        
        # Get recent anomalies details
        recent_anomalies = []
        for a in anomalies[:5]:
            try:
                recent_anomalies.append(json.loads(a))
            except:
                continue
        
        return {
            'user_id': user_id,
            'risk_score': round(avg_score, 3),
            'risk_level': risk_level,
            'anomaly_count': len(anomalies),
            'recent_anomalies': recent_anomalies
        }