import redis
import json
import pickle
from datetime import datetime, timedelta
import hashlib
import numpy as np
import subprocess
import os
import time

class RedisClient:
    def __init__(self, host='localhost', port=6379, db=0, password=None):
        """Initialize Redis connection"""
        self.client = redis.Redis(
            host=host,
            port=port,
            db=db,
            password=password,
            decode_responses=True
        )
        self.binary_client = redis.Redis(
            host=host,
            port=port,
            db=db,
            password=password,
            decode_responses=False
        )
        self.firewall_enabled = os.getenv('FIREWALL_ENABLED', 'false').lower() == 'true'
        
    def test_connection(self):
        """Test Redis connection"""
        try:
            self.client.ping()
            print("✅ Connected to Redis")
            return True
        except Exception as e:
            print(f"❌ Redis connection failed: {e}")
            return False
    
    # ========== UTILITY METHODS ==========
    
    def _validate_ip(self, ip):
        """Validate IP address is not None and is a string"""
        if ip is None:
            return False
        if not isinstance(ip, str):
            return False
        if ip == '':
            return False
        return True
    
    def _sanitize_value(self, value, default=0):
        """Sanitize value for Redis storage (no None values)"""
        if value is None:
            return default
        if isinstance(value, (str, int, float, bytes)):
            return value
        return default
    
    def _convert_timestamp(self, timestamp):
        """Convert timestamp to float, handling string timestamps"""
        if timestamp is None:
            return datetime.now().timestamp()
        
        # If it's already a number, return as float
        if isinstance(timestamp, (int, float)):
            return float(timestamp)
        
        # If it's a string, try to parse it
        if isinstance(timestamp, str):
            try:
                # Try ISO format first
                dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
                return dt.timestamp()
            except:
                try:
                    # Try numeric string
                    return float(timestamp)
                except:
                    # Fallback to current time
                    return datetime.now().timestamp()
        
        return datetime.now().timestamp()
    
    # ========== FLOW STATE MANAGEMENT ==========
    
    def store_flow_state(self, flow_key, packet_data, ttl_seconds=60):
        """Store flow state with TTL - fixed None handling and timestamp conversion"""
        flow_hash = f"flow:{flow_key}"
        
        try:
            # Convert timestamp properly
            timestamp = self._convert_timestamp(packet_data.get('timestamp'))
            
            # Sanitize all values before storing
            packet_count = self._sanitize_value(packet_data.get('packet_count'), 1)
            byte_count = self._sanitize_value(packet_data.get('length', packet_data.get('packet_len', 0)), 0)
            src_ip = self._sanitize_value(packet_data.get('src_ip', ''), '')
            dst_ip = self._sanitize_value(packet_data.get('dst_ip', ''), '')
            src_port = self._sanitize_value(packet_data.get('src_port', 0), 0)
            dst_port = self._sanitize_value(packet_data.get('dst_port', 0), 0)
            protocol = self._sanitize_value(packet_data.get('protocol', 0), 0)
            
            # Store flow state with sanitized values
            self.client.hincrby(flow_hash, 'packet_count', packet_count)
            self.client.hincrby(flow_hash, 'byte_count', byte_count)
            self.client.hset(flow_hash, 'last_seen', timestamp)
            
            # Only set these if they have values
            if src_ip:
                self.client.hset(flow_hash, 'src_ip', src_ip)
            if dst_ip:
                self.client.hset(flow_hash, 'dst_ip', dst_ip)
            
            self.client.hset(flow_hash, 'src_port', src_port)
            self.client.hset(flow_hash, 'dst_port', dst_port)
            self.client.hset(flow_hash, 'protocol', protocol)
            
            # Store timestamp in sorted set - ensure it's a float
            try:
                self.client.zadd(f"flow_timestamps:{flow_key}", 
                                {str(timestamp): timestamp})
            except redis.exceptions.ResponseError as e:
                # If still fails, try alternative approach
                print(f"⚠️ ZADD failed, trying alternative: {e}")
                self.client.zadd(f"flow_timestamps:{flow_key}", 
                                {str(timestamp): float(timestamp)})
            
            # Set expiration
            self.client.expire(flow_hash, ttl_seconds)
            self.client.expire(f"flow_timestamps:{flow_key}", ttl_seconds)
            
        except Exception as e:
            print(f"❌ Error storing flow state for {flow_key}: {e}")
            # Don't raise, just log to prevent thread crash
        
    def get_flow_state(self, flow_key):
        """Retrieve flow state"""
        flow_hash = f"flow:{flow_key}"
        timestamps_key = f"flow_timestamps:{flow_key}"
        
        try:
            flow_data = self.client.hgetall(flow_hash)
            timestamps = self.client.zrange(timestamps_key, 0, -1, withscores=True)
            
            if flow_data and timestamps:
                # Convert to proper types
                for key in ['packet_count', 'byte_count', 'src_port', 'dst_port', 'protocol']:
                    if key in flow_data:
                        try:
                            flow_data[key] = int(flow_data[key])
                        except:
                            pass
                
                # Handle last_seen timestamp
                if 'last_seen' in flow_data:
                    try:
                        flow_data['last_seen'] = float(flow_data['last_seen'])
                    except:
                        pass
                
                flow_data['timestamps'] = [float(t[1]) for t in timestamps]
                return flow_data
        except Exception as e:
            print(f"❌ Error getting flow state for {flow_key}: {e}")
            
        return None
    
    def get_all_active_flows(self):
        """Get all active flow keys"""
        try:
            flow_keys = self.client.keys("flow:*")
            return [k.replace("flow:", "") for k in flow_keys if k.startswith("flow:")]
        except Exception as e:
            print(f"❌ Error getting active flows: {e}")
            return []
    
    # ========== THREAT INTELLIGENCE CACHE ==========
    
    def cache_ip_reputation(self, ip, reputation_data, ttl_hours=24):
        """Cache IP reputation data"""
        if not self._validate_ip(ip):
            return
            
        try:
            key = f"ip_rep:{ip}"
            self.client.setex(
                key,
                timedelta(hours=ttl_hours),
                json.dumps(reputation_data)
            )
        except Exception as e:
            print(f"❌ Error caching IP reputation for {ip}: {e}")
        
    def get_ip_reputation(self, ip):
        """Get cached IP reputation"""
        if not self._validate_ip(ip):
            return None
            
        try:
            key = f"ip_rep:{ip}"
            data = self.client.get(key)
            if data:
                return json.loads(data)
        except Exception as e:
            print(f"❌ Error getting IP reputation for {ip}: {e}")
        return None
    
    def is_ip_blacklisted(self, ip):
        """Quick check if IP is in blacklist cache - with validation"""
        if not self._validate_ip(ip):
            return False
        
        try:
            return self.client.sismember("blacklist:ips", ip)
        except Exception as e:
            print(f"❌ Error checking blacklist for {ip}: {e}")
            return False
    
    def add_to_blacklist(self, ip, reason="", ttl_hours=168):
        """Add IP to blacklist - with validation"""
        if not self._validate_ip(ip):
            print(f"⚠️ Cannot add invalid IP to blacklist: {ip}")
            return False
        
        try:
            self.client.sadd("blacklist:ips", ip)
            self.client.setex(f"blacklist_reason:{ip}", timedelta(hours=ttl_hours), reason or "No reason provided")
            
            # Store block timestamp
            block_time = datetime.now().isoformat()
            self.client.setex(f"blacklist_time:{ip}", timedelta(hours=ttl_hours), block_time)
            
            # Also add to firewall if enabled
            if self.firewall_enabled:
                self.block_ip_firewall(ip)
                
            print(f"🚫 IP {ip} added to blacklist: {reason}")
            return True
        except Exception as e:
            print(f"❌ Error adding {ip} to blacklist: {e}")
            return False
    
    def remove_from_blacklist(self, ip):
        """Remove IP from blacklist - with validation"""
        if not self._validate_ip(ip):
            print(f"⚠️ Cannot remove invalid IP from blacklist: {ip}")
            return False
        
        try:
            self.client.srem("blacklist:ips", ip)
            self.client.delete(f"blacklist_reason:{ip}")
            self.client.delete(f"blacklist_time:{ip}")
            
            # Remove from firewall if enabled
            if self.firewall_enabled:
                self.unblock_ip_firewall(ip)
                
            print(f"✅ IP {ip} removed from blacklist")
            return True
        except Exception as e:
            print(f"❌ Error removing {ip} from blacklist: {e}")
            return False
    
    def get_blacklisted_ips(self):
        """Get all blacklisted IPs with reasons and timestamps"""
        try:
            ips = self.client.smembers("blacklist:ips")
            result = []
            for ip in ips:
                if ip:  # Skip empty IPs
                    reason = self.client.get(f"blacklist_reason:{ip}")
                    block_time = self.client.get(f"blacklist_time:{ip}")
                    
                    # If no stored time, use current time as fallback
                    if not block_time:
                        block_time = datetime.now().isoformat()
                    
                    result.append({
                        'ip': ip,
                        'reason': reason or 'No reason provided',
                        'timestamp': block_time
                    })
            return result
        except Exception as e:
            print(f"❌ Error getting blacklisted IPs: {e}")
            return []
    
    # ========== FIREWALL MANAGEMENT ==========
    
    def block_ip_firewall(self, ip):
        """Add IP to Windows Firewall block list"""
        if not self._validate_ip(ip):
            return
            
        try:
            # Handle both IPv4 and IPv6
            ip_clean = ip.replace('.', '_').replace(':', '_')
            rule_name = f"Block_Malicious_IP_{ip_clean}"
            
            # Check if rule already exists
            check_cmd = f'netsh advfirewall firewall show rule name="{rule_name}"'
            result = subprocess.run(check_cmd, shell=True, capture_output=True, text=True)
            
            if "No rules match" in result.stdout:
                # Create new rule
                cmd = f'netsh advfirewall firewall add rule name="{rule_name}" dir=in action=block remoteip={ip}'
                subprocess.run(cmd, shell=True, capture_output=True)
                print(f"🛡️ Added firewall rule: {rule_name}")
                
                # Also block outbound
                cmd_out = f'netsh advfirewall firewall add rule name="{rule_name}_out" dir=out action=block remoteip={ip}'
                subprocess.run(cmd_out, shell=True, capture_output=True)
            else:
                print(f"🛡️ Firewall rule already exists for {ip}")
                
        except Exception as e:
            print(f"❌ Failed to add firewall rule for {ip}: {e}")
    
    def unblock_ip_firewall(self, ip):
        """Remove IP from Windows Firewall block list"""
        if not self._validate_ip(ip):
            return
            
        try:
            ip_clean = ip.replace('.', '_').replace(':', '_')
            rule_name = f"Block_Malicious_IP_{ip_clean}"
            
            # Delete inbound rule
            cmd = f'netsh advfirewall firewall delete rule name="{rule_name}"'
            subprocess.run(cmd, shell=True, capture_output=True)
            
            # Delete outbound rule
            cmd_out = f'netsh advfirewall firewall delete rule name="{rule_name}_out"'
            subprocess.run(cmd_out, shell=True, capture_output=True)
            
            print(f"🛡️ Removed firewall rules for {ip}")
        except Exception as e:
            print(f"❌ Failed to remove firewall rule for {ip}: {e}")
    
    # ========== AUTO-BLOCKING ==========
    
    def check_and_block_ip(self, ip, alert_count, threshold=50):
        """Auto-block IP if it exceeds threshold - with validation"""
        if not self._validate_ip(ip):
            return False
        
        try:
            if alert_count >= threshold:
                # Check if already blocked
                if not self.is_ip_blacklisted(ip):
                    reason = f"Auto-blocked after {alert_count} alerts"
                    self.add_to_blacklist(ip, reason)
                    
                    # Store block event
                    block_event = {
                        'timestamp': datetime.now().isoformat(),
                        'ip': ip,
                        'alert_count': alert_count,
                        'reason': reason,
                        'action': 'blocked'
                    }
                    self.binary_client.lpush('block_events', json.dumps(block_event))
                    self.binary_client.ltrim('block_events', 0, 999)
                    
                    print(f"🚫 AUTO-BLOCKED IP {ip} after {alert_count} alerts")
                    return True
        except Exception as e:
            print(f"❌ Error auto-blocking IP {ip}: {e}")
        return False
    def get_ip_alert_count(self, ip):
    
     if not self._validate_ip(ip):
        return 0
     
     try:
        # Direct Redis get, not using get_stat
        count = self.client.get(f"ip_alert_count:{ip}")
        return int(count) if count else 0
     except Exception as e:
        print(f"❌ Error getting alert count for {ip}: {e}")
        return 0
    def increment_ip_alert_count(self, ip):
        """Increment alert count for IP - with validation"""
        if not self._validate_ip(ip):
            return 0
        
        try:
            key = f"ip_alert_count:{ip}"
            count = self.client.incr(key)
            self.client.expire(key, 86400)  # Reset daily
            return count
        except Exception as e:
            print(f"❌ Error incrementing alert count for {ip}: {e}")
            return 0
    
    # ========== RATE LIMITING ==========
    
    def check_rate_limit(self, key, limit, window_seconds):
        """Check if key has exceeded rate limit"""
        try:
            current = self.client.get(f"rate:{key}")
            if current and int(current) >= limit:
                return False
            
            pipe = self.client.pipeline()
            pipe.incr(f"rate:{key}")
            pipe.expire(f"rate:{key}", window_seconds)
            pipe.execute()
            
            return True
        except Exception as e:
            print(f"❌ Error checking rate limit for {key}: {e}")
            return False
    
    def get_rate_count(self, key):
        """Get current rate count"""
        try:
            count = self.client.get(f"rate:{key}")
            return int(count) if count else 0
        except Exception as e:
            print(f"❌ Error getting rate count for {key}: {e}")
            return 0
    
    # ========== ANOMALY SCORE CACHING ==========
    
    def cache_flow_score(self, flow_key, score, ttl_seconds=300):
        """Cache anomaly score for a flow"""
        try:
            self.client.setex(f"score:{flow_key}", ttl_seconds, score)
        except Exception as e:
            print(f"❌ Error caching score for {flow_key}: {e}")
        
    def get_cached_score(self, flow_key):
        """Get cached anomaly score"""
        try:
            score = self.client.get(f"score:{flow_key}")
            return float(score) if score else None
        except Exception as e:
            print(f"❌ Error getting cached score for {flow_key}: {e}")
            return None
    
    # ========== ALERT DEDUPLICATION ==========
    
    def is_duplicate_alert(self, alert_hash, window_seconds=60):
        """Check if similar alert was sent recently"""
        try:
            key = f"alert_hash:{alert_hash}"
            if self.client.exists(key):
                return True
            
            self.client.setex(key, window_seconds, "1")
            return False
        except Exception as e:
            print(f"❌ Error checking duplicate alert: {e}")
            return False
    
    def generate_alert_hash(self, alert_data):
        """Generate hash for alert deduplication"""
        try:
            src_ip = alert_data.get('src_ip', '')
            dst_ip = alert_data.get('dst_ip', '')
            threat_level = alert_data.get('threat_level', 'unknown')
            alert_str = f"{src_ip}-{dst_ip}-{threat_level}"
            return hashlib.md5(alert_str.encode()).hexdigest()
        except Exception as e:
            print(f"❌ Error generating alert hash: {e}")
            return hashlib.md5(str(time.time()).encode()).hexdigest()
    
    # ========== STATISTICS AND METRICS ==========
    
    def increment_stat(self, stat_name, increment=1):
        """Increment a statistics counter"""
        try:
            return self.client.incrby(f"stats:{stat_name}", increment)
        except Exception as e:
            print(f"❌ Error incrementing stat {stat_name}: {e}")
            return 0
        
    def get_stat(self, stat_name):
        """Get statistics counter"""
        try:
            val = self.client.get(f"stats:{stat_name}")
            return int(val) if val else 0
        except Exception as e:
            print(f"❌ Error getting stat {stat_name}: {e}")
            return 0
    
    def set_stat(self, stat_name, value):
        """Set a statistics value (for uptime, etc.)"""
        try:
            self.client.set(f"stats:{stat_name}", value)
        except Exception as e:
            print(f"❌ Error setting stat {stat_name}: {e}")
    
    def record_flow_metrics(self, flow_key, features):
        """Store flow metrics for analysis"""
        try:
            key = f"metrics:{datetime.now().strftime('%Y%m%d_%H')}"
            
            pipe = self.client.pipeline()
            pipe.hincrby(key, 'total_flows', 1)
            pipe.hincrby(key, 'total_packets', features.get('packet_count', 0))
            pipe.hincrby(key, 'total_bytes', features.get('byte_count', 0))
            
            if features.get('prediction', 0) == 1:
                pipe.hincrby(key, 'anomalies', 1)
                threat_level = features.get('threat_level', 'UNKNOWN')
                pipe.hincrby(key, f'anomalies_{threat_level}', 1)
            
            pipe.expire(key, 86400)
            pipe.execute()
        except Exception as e:
            print(f"❌ Error recording flow metrics for {flow_key}: {e}")
    
    # ========== BLOCK EVENTS ==========
    
    def get_recent_block_events(self, limit=50):
        """Get recent block events"""
        try:
            events = self.binary_client.lrange('block_events', 0, limit - 1)
            return [json.loads(e) for e in events] if events else []
        except Exception as e:
            print(f"❌ Error getting block events: {e}")
            return []
    
    # ========== ALERT STORAGE ==========
    
    def store_alert(self, alert):
        """Store alert in Redis"""
        try:
            alert_key = f"alert:{datetime.now().strftime('%Y%m%d_%H')}"
            self.binary_client.zadd(
                alert_key,
                {json.dumps(alert): alert.get('id', 0)}
            )
            self.binary_client.expire(alert_key, 86400)
            
            # Add to recent alerts list
            self.binary_client.lpush('recent_alerts', json.dumps(alert))
            self.binary_client.ltrim('recent_alerts', 0, 99)
            self.binary_client.expire('recent_alerts', 3600)
        except Exception as e:
            print(f"❌ Error storing alert: {e}")
    
    def get_recent_alerts(self, limit=1000):
        """Get recent alerts"""
        try:
            alerts = self.binary_client.lrange('recent_alerts', 0, limit - 1)
            return [json.loads(a) for a in alerts] if alerts else []
        except Exception as e:
            print(f"❌ Error getting recent alerts: {e}")
            return []
    
    # ========== CLEANUP ==========
    
    def cleanup_old_flows(self, older_than_seconds=60):
        """Remove flow data older than specified time"""
        try:
            cutoff_time = datetime.now().timestamp() - older_than_seconds
            flow_keys = self.client.keys("flow:*")
            
            for key in flow_keys:
                last_seen = self.client.hget(key, 'last_seen')
                if last_seen:
                    try:
                        if float(last_seen) < cutoff_time:
                            flow_id = key.replace("flow:", "")
                            self.client.delete(key)
                            self.client.delete(f"flow_timestamps:{flow_id}")
                            print(f"🧹 Cleaned up flow: {flow_id}")
                    except (ValueError, TypeError):
                        # Skip if last_seen is not a valid float
                        pass
        except Exception as e:
            print(f"❌ Error cleaning up old flows: {e}")
    
    # ========== HEALTH CHECKS ==========
    
    def get_system_health(self):
        """Get system health information"""
        try:
            info = self.client.info()
            return {
                'connected_clients': info.get('connected_clients', 0),
                'used_memory_human': info.get('used_memory_human', '0'),
                'total_commands_processed': info.get('total_commands_processed', 0),
                'uptime_in_seconds': info.get('uptime_in_seconds', 0),
                'redis_version': info.get('redis_version', 'unknown'),
                'role': info.get('role', 'unknown')
            }
        except Exception as e:
            print(f"❌ Error getting system health: {e}")
            return None
        

    # Add this method to RedisClient class
def debug_blacklist(self):
    """Debug method to check blacklist status"""
    try:
        blocked_ips = self.client.smembers("blacklist:ips")
        print(f"🔍 Blacklisted IPs in Redis: {blocked_ips}")
        
        for ip in blocked_ips:
            reason = self.client.get(f"blacklist_reason:{ip}")
            block_time = self.client.get(f"blacklist_time:{ip}")
            print(f"   IP: {ip} - Reason: {reason} - Time: {block_time}")
        
        return {
            'count': len(blocked_ips),
            'ips': list(blocked_ips),
            'details': [{'ip': ip, 'reason': self.client.get(f"blacklist_reason:{ip}"), 
                        'time': self.client.get(f"blacklist_time:{ip}")} for ip in blocked_ips]
        }
    except Exception as e:
        print(f"❌ Debug error: {e}")
        return {'error': str(e)}