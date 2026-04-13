"""
Zero-Trust Policy Engine - Main orchestrator
"""
import json
from typing import Dict, List, Optional
from datetime import datetime
from .device_fingerprint import DeviceFingerprinter
from .trust_scorer import TrustScorer

class ZeroTrustEngine:
    def __init__(self, redis_client):
        self.redis = redis_client
        self.device_fingerprinter = DeviceFingerprinter(redis_client)
        self.trust_scorer = TrustScorer(redis_client)
        self.policies = self._load_policies()
        
    def _load_policies(self) -> Dict:
        """Load zero-trust policies from Redis"""
        policies = self.redis.client.get("zero_trust:policies")
        if policies:
            return json.loads(policies)
        
        # Default policies
        return {
            'default': {
                'require_device_verification': True,
                'minimum_trust_level': 'MEDIUM',
                'require_2fa': False,
                'allow_list': [],
                'block_list': []
            },
            'critical_assets': {
                'require_device_verification': True,
                'minimum_trust_level': 'CRITICAL',
                'require_2fa': True,
                'allow_list': ['10.180.203.153', '10.202.70.59'],
                'block_list': []
            },
            'public_access': {
                'require_device_verification': False,
                'minimum_trust_level': 'LOW',
                'require_2fa': False,
                'allow_list': [],
                'block_list': ['10.0.0.0/8']
            }
        }
    
    def enforce_access(self, source_ip: str, destination_ip: str, 
                       user: str = None, context: Dict = None) -> Dict:
        """
        Enforce zero-trust access policy
        Returns: {'allowed': bool, 'reason': str, 'actions': list}
        """
        context = context or {}
        
        # Determine policy based on destination
        policy = self._get_policy_for_destination(destination_ip)
        
        # Step 1: Check IP blacklist
        if self.redis.is_ip_blacklisted(source_ip):
            return {
                'allowed': False,
                'reason': 'IP is blacklisted',
                'actions': ['block', 'log'],
                'trust_score': 0.0
            }
        
        # Step 2: Check allow/block lists
        if source_ip in policy.get('block_list', []):
            return {
                'allowed': False,
                'reason': 'IP in block list',
                'actions': ['block', 'log'],
                'trust_score': 0.0
            }
        
        # Step 3: Device verification
        device_verified = True
        if policy.get('require_device_verification', True):
            device_verified = self.device_fingerprinter.verify_device(source_ip)
            if not device_verified:
                self.redis.increment_stat('zero_trust_device_violations')
                return {
                    'allowed': False,
                    'reason': 'Device verification failed',
                    'actions': ['block', 'alert_admin', 'quarantine'],
                    'trust_score': 0.3
                }
        
        # Step 4: Trust score calculation
        trust_score = self.trust_scorer.calculate_trust_score(source_ip, context)
        required_level = policy.get('minimum_trust_level', 'MEDIUM')
        
        if not self.trust_scorer.enforce_trust_level(source_ip, required_level):
            return {
                'allowed': False,
                'reason': f'Insufficient trust score ({trust_score:.2f})',
                'actions': ['block', 'require_mfa', 'log'],
                'trust_score': trust_score
            }
        
        # Step 5: Multi-factor authentication check
        if policy.get('require_2fa', False):
            mfa_verified = self._check_mfa(user, source_ip)
            if not mfa_verified:
                return {
                    'allowed': False,
                    'reason': 'MFA required',
                    'actions': ['block', 'challenge_mfa', 'log'],
                    'trust_score': trust_score
                }
        
        # Step 6: Context-aware restrictions
        context_allowed, context_reason = self._check_context_restrictions(source_ip, context)
        if not context_allowed:
            return {
                'allowed': False,
                'reason': context_reason,
                'actions': ['block', 'log'],
                'trust_score': trust_score
            }
        
        # Access granted - apply micro-segmentation
        actions = ['allow', 'log']
        
        # If trust score is low, restrict access
        if trust_score < 0.7:
            actions.append('restrict_bandwidth')
            actions.append('monitor_closely')
        
        # Record successful access
        self._record_access(source_ip, destination_ip, trust_score)
        
        return {
            'allowed': True,
            'reason': 'Access granted',
            'actions': actions,
            'trust_score': trust_score,
            'policy': policy
        }
    
    def _get_policy_for_destination(self, ip: str) -> Dict:
        """Get appropriate policy for destination IP"""
        # Check if critical asset
        critical_assets = self.redis.client.smembers("critical_assets")
        if ip in critical_assets:
            return self.policies.get('critical_assets', self.policies['default'])
        
        # Check if public IP
        if self._is_public_ip(ip):
            return self.policies.get('public_access', self.policies['default'])
        
        return self.policies['default']
    
    def _is_public_ip(self, ip: str) -> bool:
        """Check if IP is public"""
        private_prefixes = ['10.', '172.16.', '172.17.', '172.18.', '172.19.',
                           '172.20.', '172.21.', '172.22.', '172.23.', '172.24.',
                           '172.25.', '172.26.', '172.27.', '172.28.', '172.29.',
                           '172.30.', '172.31.', '192.168.', '127.', '0.']
        
        return not any(ip.startswith(prefix) for prefix in private_prefixes)
    
    def _check_mfa(self, user: str, ip: str) -> bool:
        """Check if MFA has been completed"""
        if not user:
            return False
        
        # Check if MFA was completed in last 5 minutes
        mfa_key = f"mfa_verified:{user}:{ip}"
        mfa_status = self.redis.client.get(mfa_key)
        
        return mfa_status == "verified"
    
    def _check_context_restrictions(self, ip: str, context: Dict) -> tuple:
        """Check context-based restrictions"""
        # Example: Check if accessing from restricted location
        if context.get('country') in self.redis.client.smembers("restricted_countries"):
            return False, f"Access from restricted country: {context['country']}"
        
        # Example: Check if using VPN
        if context.get('is_vpn', False):
            return False, "VPN access not permitted"
        
        # Example: Check time-based restrictions
        current_hour = datetime.now().hour
        restricted_hours = self.redis.client.lrange("restricted_hours", 0, -1)
        if current_hour in restricted_hours:
            return False, f"Access restricted during hour {current_hour}"
        
        return True, "Context checks passed"
    
    def _record_access(self, source: str, destination: str, trust_score: float):
        """Record access attempt for analytics"""
        access_record = {
            'timestamp': datetime.now().isoformat(),
            'source': source,
            'destination': destination,
            'trust_score': trust_score,
            'policy_applied': 'zero_trust'
        }
        
        # Store in Redis
        self.redis.client.lpush(f"access_history:{source}", json.dumps(access_record))
        self.redis.client.ltrim(f"access_history:{source}", 0, 99)
        
        # Increment stats
        self.redis.increment_stat('zero_trust_access_granted')
    
    def update_policy(self, policy_name: str, policy: Dict):
        """Update zero-trust policy"""
        self.policies[policy_name] = policy
        self.redis.client.setex("zero_trust:policies", 86400, json.dumps(self.policies))
    
    def get_policy_violations(self, hours: int = 24) -> List[Dict]:
        """Get recent policy violations"""
        violations = []
        violation_keys = self.redis.client.keys("zero_trust_violation:*")
        
        for key in violation_keys:
            data = self.redis.client.get(key)
            if data:
                violations.append(json.loads(data))
        
        return sorted(violations, key=lambda x: x['timestamp'], reverse=True)
    
    def get_trust_statistics(self) -> Dict:
        """Get zero-trust statistics"""
        return {
            'total_access_attempts': self.redis.get_stat('zero_trust_access_granted'),
            'device_violations': self.redis.get_stat('zero_trust_device_violations'),
            'policy_violations': self.redis.get_stat('zero_trust_policy_violations'),
            'average_trust_score': self._calculate_average_trust_score(),
            'active_trust_scores': self._count_active_trust_scores()
        }
    
    def _calculate_average_trust_score(self) -> float:
        """Calculate average trust score across active IPs"""
        scores = []
        score_keys = self.redis.client.keys("trust_score:*")
        
        for key in score_keys:
            data = self.redis.client.get(key)
            if data:
                try:
                    score = json.loads(data)['score']
                    scores.append(score)
                except:
                    pass
        
        if scores:
            return sum(scores) / len(scores)
        return 0.0
    
    def _count_active_trust_scores(self) -> int:
        """Count number of active trust scores"""
        return len(self.redis.client.keys("trust_score:*"))