# app/phase2/peer_group.py
"""
Peer Group Analysis for UEBA
Compares user behavior against similar users
"""
import json
import numpy as np
from typing import Dict, List, Optional
from collections import defaultdict

class PeerGroupAnalyzer:
    """Analyze user behavior compared to peer groups"""
    
    def __init__(self, redis_client, user_baseline):
        self.redis = redis_client
        self.user_baseline = user_baseline
        
        # Peer group definitions
        self.peer_groups = {
            'executive': ['CEO', 'CFO', 'CTO', 'VP'],
            'engineering': ['developer', 'engineer', 'architect'],
            'sales': ['sales', 'account_manager', 'business_dev'],
            'finance': ['accountant', 'finance', 'treasury'],
            'hr': ['hr', 'recruiter', 'people_ops'],
            'it_admin': ['admin', 'sysadmin', 'network_admin']
        }
    
    def assign_peer_group(self, user_id: str) -> str:
        """Assign user to appropriate peer group based on role/department"""
        # Try to get from Redis cache
        cached = self.redis.client.get(f"ueba:peer_group:{user_id}")
        if cached:
            return cached
        
        # Default to engineering for now
        # In production, you'd query LDAP/Active Directory
        peer_group = 'engineering'
        
        self.redis.client.setex(f"ueba:peer_group:{user_id}", 86400, peer_group)
        return peer_group
    
    def get_peer_group_baseline(self, peer_group: str) -> Dict:
        """Calculate baseline for entire peer group"""
        # Get all users in this peer group
        users = self._get_users_in_peer_group(peer_group)
        
        if not users:
            return {'status': 'no_users', 'samples': 0}
        
        # Collect all user baselines
        all_activities = []
        
        for user in users:
            baseline = self.user_baseline.get_baseline(user)
            if baseline:
                all_activities.append(baseline)
        
        if not all_activities:
            return {'status': 'insufficient_data', 'samples': 0}
        
        # Calculate aggregated metrics
        return {
            'peer_group': peer_group,
            'user_count': len(users),
            'sample_count': len(all_activities),
            'aggregate_profile': self._aggregate_profiles(all_activities)
        }
    
    def _get_users_in_peer_group(self, peer_group: str) -> List[str]:
        """Get all users in a peer group"""
        # In production, this would query LDAP
        # For now, return sample users
        sample_users = [
            '10.180.203.59',
            '10.180.203.60', 
            '10.180.203.61'
        ]
        return sample_users
    
    def _aggregate_profiles(self, profiles: List[Dict]) -> Dict:
        """Aggregate multiple user profiles"""
        if not profiles:
            return {}
        
        # Aggregate metrics
        avg_bytes = []
        avg_packets = []
        peak_hours_all = []
        
        for profile in profiles:
            stats = profile.get('statistical_profile', {})
            avg_bytes.append(stats.get('bytes', {}).get('mean', 0))
            avg_packets.append(stats.get('packets', {}).get('mean', 0))
            peak_hours_all.extend(profile.get('peak_hours', []))
        
        return {
            'avg_bytes_mean': np.mean(avg_bytes) if avg_bytes else 0,
            'avg_bytes_std': np.std(avg_bytes) if avg_bytes else 0,
            'avg_packets_mean': np.mean(avg_packets) if avg_packets else 0,
            'avg_packets_std': np.std(avg_packets) if avg_packets else 0,
            'common_peak_hours': self._get_common_hours(peak_hours_all)
        }
    
    def _get_common_hours(self, hours: List[int]) -> List[int]:
        """Get most common peak hours across users"""
        if not hours:
            return []
        
        hour_counts = defaultdict(int)
        for h in hours:
            hour_counts[h] += 1
        
        # Return top 3 hours
        return sorted(hour_counts, key=hour_counts.get, reverse=True)[:3]
    
    def compare_with_peers(self, user_id: str, activity: Dict) -> Dict:
        """Compare user activity with peer group"""
        
        peer_group = self.assign_peer_group(user_id)
        group_baseline = self.get_peer_group_baseline(peer_group)
        
        if group_baseline.get('status') == 'insufficient_data':
            return {
                'peer_group': peer_group,
                'peer_deviation': 0,
                'deviations': [],
                'is_outlier': False
            }
        
        deviations = []
        total_deviation = 0
        
        # Get user baseline
        user_baseline = self.user_baseline.get_baseline(user_id)
        
        if user_baseline:
            # Compare data volume with peers
            user_avg_bytes = user_baseline.get('statistical_profile', {}).get('bytes', {}).get('mean', 0)
            peer_avg_bytes = group_baseline.get('aggregate_profile', {}).get('avg_bytes_mean', 0)
            peer_std_bytes = group_baseline.get('aggregate_profile', {}).get('avg_bytes_std', 1)
            
            if peer_avg_bytes > 0:
                byte_deviation = abs(user_avg_bytes - peer_avg_bytes) / peer_avg_bytes
                if byte_deviation > 2:
                    deviations.append({
                        'metric': 'data_volume',
                        'user_value': user_avg_bytes,
                        'peer_average': peer_avg_bytes,
                        'deviation': byte_deviation
                    })
                    total_deviation += min(1.0, byte_deviation / 5)
            
            # Compare peak hours with peers
            user_peak_hours = set(user_baseline.get('peak_hours', []))
            peer_peak_hours = set(group_baseline.get('aggregate_profile', {}).get('common_peak_hours', []))
            
            if peer_peak_hours and not user_peak_hours.intersection(peer_peak_hours):
                deviations.append({
                    'metric': 'peak_hours',
                    'user_hours': list(user_peak_hours),
                    'peer_hours': list(peer_peak_hours),
                    'deviation': 1.0
                })
                total_deviation += 0.5
        
        # Calculate final deviation score
        peer_deviation = min(1.0, total_deviation / 2)
        
        return {
            'peer_group': peer_group,
            'peer_deviation': peer_deviation,
            'deviations': deviations,
            'is_outlier': peer_deviation > 0.6,
            'group_size': group_baseline.get('user_count', 0)
        }
    
    def get_user_peer_status(self, user_id: str) -> Dict:
        """Get user's status compared to peers"""
        peer_group = self.assign_peer_group(user_id)
        group_baseline = self.get_peer_group_baseline(peer_group)
        
        return {
            'peer_group': peer_group,
            'group_size': group_baseline.get('user_count', 0),
            'is_outlier': self._is_user_outlier(user_id, peer_group)
        }
    
    def _is_user_outlier(self, user_id: str, peer_group: str) -> bool:
        """Check if user is an outlier in peer group"""
        # Check recent anomalies
        anomalies = self.redis.client.lrange(f"ueba:anomalies:{user_id}", 0, 4)
        
        if len(anomalies) >= 3:
            return True
        
        # Check risk score
        risk_data = self.redis.client.get(f"ueba:risk:{user_id}")
        if risk_data:
            risk = json.loads(risk_data)
            if risk.get('score', 0) > 0.6:
                return True
        
        return False