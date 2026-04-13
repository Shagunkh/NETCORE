# app/phase2/user_baseline.py
"""
IP/Device Behavior Baseline Profiling for Network NIDS
Builds and maintains behavioral baselines for IP addresses and devices
"""
import json
import numpy as np
from datetime import datetime, timedelta
from typing import Dict, List, Optional
from collections import defaultdict

class UserBaseline:
    """Build and maintain behavioral baselines for IP addresses (network entities)"""
    
    def __init__(self, redis_client):
        self.redis = redis_client
        self.baseline_window_days = 30
        
    def build_baseline(self, ip_address: str) -> Dict:
        """Build behavioral baseline for an IP address"""
        
        # Get IP's historical data from alerts
        activities = self._get_ip_activities(ip_address)
        
        if len(activities) < 10:
            return {'status': 'insufficient_data', 'samples': len(activities), 'ip': ip_address}
        
        # Build main baseline
        baseline = {
            'ip': ip_address,
            'user_id': ip_address,  # For compatibility with anomaly_scorer
            'last_updated': datetime.now().isoformat(),
            'samples': len(activities),
            
            # Time-based behavior
            'active_hours': self._analyze_active_hours(activities),
            'peak_hours': self._calculate_peak_hours(activities),
            'weekly_pattern': self._analyze_weekly_pattern(activities),
            
            # Network behavior
            'data_volume': self._calculate_data_volume(activities),
            'packet_rate': self._calculate_packet_rate(activities),
            'connection_patterns': self._analyze_connection_patterns(activities),
            
            # Destination patterns
            'frequent_destinations': self._analyze_frequent_destinations(activities),
            'frequent_ports': self._analyze_frequent_ports(activities),
            'protocol_distribution': self._analyze_protocols(activities),
            
            # Access patterns (for compatibility)
            'accessed_resources': self._analyze_resource_access(activities),
            'access_frequency': self._calculate_access_frequency(activities),
            
            # Statistical profiles
            'statistical_profile': self._build_statistical_profile(activities)
        }
        
        # Add compatibility fields for anomaly_scorer
        baseline['login_times'] = baseline['active_hours']  # For time anomaly
        baseline['login_locations'] = self._analyze_login_locations(activities)  # For location anomaly
        
        # Add connection patterns compatibility
        baseline['connection_patterns']['frequent_destinations'] = {
            ip: count for ip, count in self._get_destination_counts(activities).items()
        }
        baseline['connection_patterns']['frequent_ports'] = {
            port: count for port, count in self._get_port_counts(activities).items()
        }
        
        # Store baseline
        self.redis.client.setex(
            f"ueba:baseline:{ip_address}",
            86400 * 7,  # 7 days
            json.dumps(baseline)
        )
        
        print(f"   📊 Baseline built for {ip_address}: {len(activities)} samples")
        return baseline
    
    def _get_ip_activities(self, ip_address: str) -> List[Dict]:
        """Get IP's historical activities from Redis alerts - INCREASED LIMIT"""
        activities = []
        
        # Get MORE alerts from Redis (increased limit)
        alerts = self.redis.get_recent_alerts(5000)
        
        for alert in alerts:
            # Check if this alert involves our IP as source
            if alert.get('src_ip') == ip_address:
                activities.append({
                    'timestamp': alert.get('timestamp'),
                    'src_ip': alert.get('src_ip'),
                    'dst_ip': alert.get('dst_ip'),
                    'src_port': alert.get('src_port'),
                    'dst_port': alert.get('dst_port'),
                    'protocol': alert.get('protocol'),
                    'bytes': alert.get('byte_count', 0),
                    'packets': alert.get('packet_count', 0),
                    'threat_level': alert.get('threat_level')
                })
        
        # Also check if there are any flows for this IP in Redis
        try:
            flow_keys = self.redis.client.keys("flow:*")
            for fkey in flow_keys:
                flow_data = self.redis.client.hgetall(fkey)
                if flow_data.get('src_ip') == ip_address:
                    activities.append({
                        'timestamp': flow_data.get('last_seen', datetime.now().isoformat()),
                        'src_ip': ip_address,
                        'dst_ip': flow_data.get('dst_ip', ''),
                        'dst_port': int(flow_data.get('dst_port', 0)),
                        'bytes': int(flow_data.get('byte_count', 0)),
                        'packets': int(flow_data.get('packet_count', 0)),
                        'protocol': int(flow_data.get('protocol', 0))
                    })
        except Exception as e:
            print(f"   ⚠️ Error reading flows for {ip_address}: {e}")
        
        # Also check for any recent packets in the flow buffer
        try:
            flow_buffer_keys = self.redis.client.keys("flow_timestamps:*")
            for fkey in flow_buffer_keys:
                flow_id = fkey.replace("flow_timestamps:", "")
                timestamps = self.redis.client.zrange(fkey, 0, -1, withscores=True)
                if timestamps:
                    # Get flow data from flow hash
                    flow_hash = f"flow:{flow_id}"
                    flow_data = self.redis.client.hgetall(flow_hash)
                    if flow_data.get('src_ip') == ip_address:
                        for ts, score in timestamps[:10]:  # Take last 10 timestamps
                            activities.append({
                                'timestamp': datetime.fromtimestamp(score).isoformat(),
                                'src_ip': ip_address,
                                'dst_ip': flow_data.get('dst_ip', ''),
                                'dst_port': int(flow_data.get('dst_port', 0)),
                                'bytes': int(flow_data.get('byte_count', 0)),
                                'packets': int(flow_data.get('packet_count', 0)),
                                'protocol': int(flow_data.get('protocol', 0))
                            })
        except Exception as e:
            print(f"   ⚠️ Error reading flow buffers: {e}")
        
        # Remove duplicates based on timestamp
        seen = set()
        unique_activities = []
        for a in activities:
            key = f"{a.get('timestamp')}-{a.get('dst_ip')}"
            if key not in seen:
                seen.add(key)
                unique_activities.append(a)
        
        return unique_activities
    
    def _get_destination_counts(self, activities: List[Dict]) -> Dict[str, int]:
        """Get destination IP counts"""
        counts = defaultdict(int)
        for a in activities:
            dst = a.get('dst_ip', 'unknown')
            if dst:
                counts[dst] += 1
        return dict(counts)
    
    def _get_port_counts(self, activities: List[Dict]) -> Dict[int, int]:
        """Get destination port counts"""
        counts = defaultdict(int)
        for a in activities:
            port = a.get('dst_port', 0)
            if port:
                counts[port] += 1
        return dict(counts)
    
    def _analyze_active_hours(self, activities: List[Dict]) -> Dict:
        """Analyze when this IP is typically active"""
        if not activities:
            return {'typical_hours': [], 'unusual_hours': [], 'most_active_hour': None}
        
        hours = []
        for a in activities:
            try:
                hour = datetime.fromisoformat(a['timestamp']).hour
                hours.append(hour)
            except:
                continue
        
        if not hours:
            return {'typical_hours': [], 'unusual_hours': [], 'most_active_hour': None}
        
        hour_counts = defaultdict(int)
        for h in hours:
            hour_counts[h] += 1
        
        total = len(hours)
        typical = [h for h, count in hour_counts.items() if count / total > 0.08]  # >8% activity
        
        return {
            'typical_hours': typical,
            'most_active_hour': max(hour_counts, key=hour_counts.get),
            'activity_distribution': dict(hour_counts),
            'unusual_hours': [h for h in range(24) if h not in typical]
        }
    
    def _analyze_weekly_pattern(self, activities: List[Dict]) -> Dict:
        """Analyze weekly activity patterns"""
        if not activities:
            return {'typical_days': [], 'weekend_activity': False}
        
        days = []
        for a in activities:
            try:
                day = datetime.fromisoformat(a['timestamp']).weekday()
                days.append(day)
            except:
                continue
        
        if not days:
            return {'typical_days': [], 'weekend_activity': False}
        
        day_counts = defaultdict(int)
        for d in days:
            day_counts[d] += 1
        
        total = len(days)
        typical_days = [d for d, count in day_counts.items() if count / total > 0.1]
        
        weekend_activity = any(d in [5, 6] for d in days)
        
        return {
            'typical_days': typical_days,
            'weekend_activity': weekend_activity,
            'day_distribution': dict(day_counts)
        }
    
    def _analyze_login_locations(self, activities: List[Dict]) -> Dict:
        """Analyze IP location patterns (geo distribution)"""
        locations = defaultdict(int)
        
        for a in activities:
            geo = a.get('src_geo', {})
            country = geo.get('country', 'Unknown')
            locations[country] += 1
        
        total = len(activities)
        primary_locations = [loc for loc, count in locations.items() if count / total > 0.2]
        
        return {
            'primary_locations': primary_locations,
            'location_distribution': dict(locations),
            'is_roaming': len(primary_locations) > 2
        }
    
    def _calculate_peak_hours(self, activities: List[Dict]) -> List[int]:
        """Calculate IP's peak activity hours"""
        if not activities:
            return []
        
        hours = []
        for a in activities:
            try:
                hour = datetime.fromisoformat(a['timestamp']).hour
                hours.append(hour)
            except:
                continue
        
        if not hours:
            return []
        
        hour_counts = defaultdict(int)
        for h in hours:
            hour_counts[h] += 1
        
        # Return top 3 peak hours
        return sorted(hour_counts, key=hour_counts.get, reverse=True)[:3]
    
    def _calculate_data_volume(self, activities: List[Dict]) -> Dict:
        """Calculate IP's typical data volume"""
        bytes_list = [a.get('bytes', 0) for a in activities]
        
        if not bytes_list:
            return {'avg': 0, 'std': 0, 'p95': 0, 'p99': 0, 'max': 0}
        
        return {
            'avg': float(np.mean(bytes_list)),
            'std': float(np.std(bytes_list)),
            'p95': float(np.percentile(bytes_list, 95)),
            'p99': float(np.percentile(bytes_list, 99)),
            'max': float(max(bytes_list))
        }
    
    def _calculate_packet_rate(self, activities: List[Dict]) -> Dict:
        """Calculate IP's packet rate patterns"""
        packets_list = [a.get('packets', 0) for a in activities]
        
        if not packets_list:
            return {'avg': 0, 'std': 0, 'p95': 0}
        
        return {
            'avg': float(np.mean(packets_list)),
            'std': float(np.std(packets_list)),
            'p95': float(np.percentile(packets_list, 95))
        }
    
    def _analyze_connection_patterns(self, activities: List[Dict]) -> Dict:
        """Analyze IP's connection patterns"""
        dst_ips = [a.get('dst_ip') for a in activities if a.get('dst_ip')]
        dst_ports = [a.get('dst_port') for a in activities if a.get('dst_port')]
        
        ip_counts = defaultdict(int)
        port_counts = defaultdict(int)
        
        for ip in dst_ips:
            ip_counts[ip] += 1
        
        for port in dst_ports:
            port_counts[port] += 1
        
        return {
            'unique_destinations': len(ip_counts),
            'unique_ports': len(port_counts),
            'avg_connections_per_day': len(activities) / max(1, len(set([a['timestamp'][:10] for a in activities])))
        }
    
    def _analyze_frequent_destinations(self, activities: List[Dict]) -> Dict:
        """Analyze IP's frequent destinations"""
        if not activities:
            return {'top_destinations': [], 'new_destination_threshold': 0.1}
        
        dst_counts = defaultdict(int)
        for a in activities:
            dst = a.get('dst_ip', 'unknown')
            dst_counts[dst] += 1
        
        total = len(activities)
        top_destinations = sorted(
            [{'ip': ip, 'count': count, 'percentage': count/total*100} 
             for ip, count in dst_counts.items()],
            key=lambda x: x['count'], reverse=True
        )[:10]
        
        return {
            'top_destinations': top_destinations,
            'total_destinations': len(dst_counts),
            'new_destination_threshold': 0.1
        }
    
    def _analyze_frequent_ports(self, activities: List[Dict]) -> Dict:
        """Analyze IP's frequently used ports"""
        if not activities:
            return {'top_ports': [], 'unusual_ports': []}
        
        port_counts = defaultdict(int)
        for a in activities:
            port = a.get('dst_port', 0)
            if port:
                port_counts[port] += 1
        
        total = len(activities)
        top_ports = sorted(
            [{'port': port, 'count': count, 'percentage': count/total*100} 
             for port, count in port_counts.items()],
            key=lambda x: x['count'], reverse=True
        )[:10]
        
        return {
            'top_ports': top_ports,
            'total_ports': len(port_counts)
        }
    
    def _analyze_protocols(self, activities: List[Dict]) -> Dict:
        """Analyze protocol usage patterns"""
        if not activities:
            return {'tcp_ratio': 0, 'udp_ratio': 0, 'other_ratio': 0}
        
        protocol_counts = defaultdict(int)
        for a in activities:
            proto = a.get('protocol', 0)
            protocol_counts[proto] += 1
        
        total = len(activities)
        
        return {
            'tcp_ratio': protocol_counts.get(6, 0) / total if total > 0 else 0,
            'udp_ratio': protocol_counts.get(17, 0) / total if total > 0 else 0,
            'other_ratio': (total - protocol_counts.get(6, 0) - protocol_counts.get(17, 0)) / total if total > 0 else 0,
            'protocol_distribution': dict(protocol_counts)
        }
    
    def _analyze_resource_access(self, activities: List[Dict]) -> Dict:
        """Analyze IP's resource access patterns"""
        resources = defaultdict(int)
        
        for a in activities:
            resource = a.get('dst_ip', 'unknown')
            resources[resource] += 1
        
        return {
            'frequent_resources': dict(sorted(resources.items(), key=lambda x: x[1], reverse=True)[:20]),
            'total_unique_resources': len(resources)
        }
    
    def _calculate_access_frequency(self, activities: List[Dict]) -> Dict:
        """Calculate IP's access frequency patterns"""
        if len(activities) < 2:
            return {'hourly_rate': 0, 'daily_rate': 0}
        
        timestamps = []
        for a in activities:
            try:
                timestamps.append(datetime.fromisoformat(a['timestamp']))
            except:
                continue
        
        if len(timestamps) < 2:
            return {'hourly_rate': 0, 'daily_rate': 0}
        
        time_span = (max(timestamps) - min(timestamps)).total_seconds() / 3600
        
        hourly_rate = len(activities) / max(time_span, 1)
        daily_rate = hourly_rate * 24
        
        return {
            'hourly_rate': round(hourly_rate, 2),
            'daily_rate': round(daily_rate, 2),
            'total_activities': len(activities)
        }
    
    def _build_statistical_profile(self, activities: List[Dict]) -> Dict:
        """Build statistical profile for anomaly detection"""
        bytes_list = [a.get('bytes', 0) for a in activities]
        packets_list = [a.get('packets', 0) for a in activities]
        
        return {
            'bytes': {
                'mean': float(np.mean(bytes_list)) if bytes_list else 0,
                'std': float(np.std(bytes_list)) if bytes_list else 0,
                'median': float(np.median(bytes_list)) if bytes_list else 0,
                'min': float(np.min(bytes_list)) if bytes_list else 0,
                'max': float(np.max(bytes_list)) if bytes_list else 0
            },
            'packets': {
                'mean': float(np.mean(packets_list)) if packets_list else 0,
                'std': float(np.std(packets_list)) if packets_list else 0,
                'median': float(np.median(packets_list)) if packets_list else 0
            }
        }
    
    def get_baseline(self, ip_address: str) -> Optional[Dict]:
        """Get IP's baseline"""
        data = self.redis.client.get(f"ueba:baseline:{ip_address}")
        if data:
            return json.loads(data)
        return None
    
    def update_baseline(self, ip_address: str, new_activity: Dict) -> Dict:
        """Update baseline with new activity"""
        baseline = self.get_baseline(ip_address)
        
        if not baseline:
            return self.build_baseline(ip_address)
        
        # Update timestamp
        baseline['last_updated'] = datetime.now().isoformat()
        baseline['samples'] += 1
        
        # Store updated baseline
        self.redis.client.setex(
            f"ueba:baseline:{ip_address}",
            86400 * 7,
            json.dumps(baseline)
        )
        
        return baseline