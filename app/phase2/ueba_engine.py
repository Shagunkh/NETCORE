# app/phase2/ueba_engine.py
"""
UEBA (User & Entity Behavior Analytics) Engine
Main orchestrator for behavioral analytics
"""
import json
import numpy as np
from datetime import datetime, timedelta
from typing import Dict, List, Optional
from collections import defaultdict

from .user_baseline import UserBaseline
from .anomaly_scorer import AnomalyScorer
from .peer_group import PeerGroupAnalyzer

class UEBAEngine:
    """Main UEBA Engine - Detects insider threats and compromised accounts"""
    
    def __init__(self, redis_client):
        self.redis = redis_client
        self.user_baseline = UserBaseline(redis_client)
        self.anomaly_scorer = AnomalyScorer(redis_client, self.user_baseline)
        self.peer_group = PeerGroupAnalyzer(redis_client, self.user_baseline)
        
        # Risk thresholds
        self.risk_thresholds = {
            'critical': 0.8,
            'high': 0.6,
            'medium': 0.4,
            'low': 0.2
        }
        
        print("   ✅ UEBA Engine initialized")
        print("   ✅ User Baseline Profiler: Ready")
        print("   ✅ Anomaly Scorer: Ready")
        print("   ✅ Peer Group Analyzer: Ready")
    
    def analyze_user_activity(self, user_id: str, activity: Dict) -> Dict:
        """Analyze a single user activity for anomalies"""
        
        # Build baseline if not exists
        baseline = self.user_baseline.get_baseline(user_id)
        if not baseline:
            baseline = self.user_baseline.build_baseline(user_id)
        
        # Detect anomalies
        anomaly_result = self.anomaly_scorer.detect_anomalies(user_id, activity)
        
        # Compare with peer group
        peer_analysis = self.peer_group.compare_with_peers(user_id, activity)
        
        # Combine scores
        final_score = max(
            anomaly_result.get('anomaly_score', 0),
            peer_analysis.get('peer_deviation', 0)
        )
        
        # Determine risk level
        risk_level = self._get_risk_level(final_score)
        
        result = {
            'user_id': user_id,
            'timestamp': datetime.now().isoformat(),
            'anomaly_score': final_score,
            'risk_level': risk_level,
            'anomalies': anomaly_result.get('anomalies', []),
            'peer_deviation': peer_analysis,
            'requires_action': final_score > 0.6,
            'recommended_action': self._get_recommended_action(final_score)
        }
        
        # Store result
        self._store_analysis(user_id, result)
        
        # Trigger alert if high risk
        if final_score > 0.7:
            self._trigger_ueba_alert(user_id, result)
        
        return result
    
    def _get_risk_level(self, score: float) -> str:
        """Get risk level from score"""
        if score >= self.risk_thresholds['critical']:
            return 'CRITICAL'
        elif score >= self.risk_thresholds['high']:
            return 'HIGH'
        elif score >= self.risk_thresholds['medium']:
            return 'MEDIUM'
        elif score >= self.risk_thresholds['low']:
            return 'LOW'
        return 'INFO'
    
    def _get_recommended_action(self, score: float) -> str:
        """Get recommended action based on risk score"""
        if score >= 0.8:
            return 'IMMEDIATE_BLOCK - Isolate user account'
        elif score >= 0.6:
            return 'REQUIRE_MFA - Force multi-factor authentication'
        elif score >= 0.4:
            return 'INVESTIGATE - Alert security team'
        elif score >= 0.2:
            return 'MONITOR - Increase logging'
        return 'LOG_ONLY - Record for analysis'
    
    def _store_analysis(self, user_id: str, result: Dict):
        """Store UEBA analysis result"""
        # Store in analysis list
        self.redis.client.lpush(f"ueba:analysis:{user_id}", json.dumps(result))
        self.redis.client.ltrim(f"ueba:analysis:{user_id}", 0, 999)
        
        # Store latest risk score
        self.redis.client.setex(
            f"ueba:risk:{user_id}",
            3600,
            json.dumps({
                'score': result['anomaly_score'],
                'level': result['risk_level'],
                'timestamp': result['timestamp']
            })
        )
        
        # Also store in a global list for quick access
        self.redis.client.lpush('ueba_all_risks', json.dumps({
            'user_id': user_id,
            'risk_score': result['anomaly_score'],
            'risk_level': result['risk_level'],
            'timestamp': result['timestamp']
        }))
        self.redis.client.ltrim('ueba_all_risks', 0, 999)
        
        # Store in user-specific anomaly list
        self.redis.client.lpush(f"ueba:anomalies:{user_id}", json.dumps({
            'timestamp': result['timestamp'],
            'anomaly_score': result['anomaly_score'],
            'anomalies': result.get('anomalies', [])
        }))
        self.redis.client.ltrim(f"ueba:anomalies:{user_id}", 0, 99)
        
        # Also store in global anomalies list
        self.redis.client.lpush('ueba_global_anomalies', json.dumps({
            'user_id': user_id,
            'timestamp': result['timestamp'],
            'anomaly_score': result['anomaly_score'],
            'anomalies': result.get('anomalies', [])
        }))
        self.redis.client.ltrim('ueba_global_anomalies', 0, 999)
        
        # Increment stats
        self.redis.increment_stat('ueba_total_analyses')
        
        print(f"   📊 UEBA Analysis stored for {user_id}: score={result['anomaly_score']:.2f}")
    
    def _trigger_ueba_alert(self, user_id: str, result: Dict):
        """Trigger alert for high-risk behavior"""
        alert = {
            'type': 'UEBA_ALERT',
            'user_id': user_id,
            'risk_score': result['anomaly_score'],
            'risk_level': result['risk_level'],
            'anomalies': result.get('anomalies', []),
            'timestamp': result['timestamp'],
            'recommended_action': result['recommended_action']
        }
        
        self.redis.client.lpush('ueba_alerts', json.dumps(alert))
        self.redis.client.ltrim('ueba_alerts', 0, 999)
        
        # Also store in global alerts list
        self.redis.client.lpush('ueba_global_alerts', json.dumps(alert))
        self.redis.client.ltrim('ueba_global_alerts', 0, 999)
        # Also store in a list for the API
        self.redis.client.lpush('ueba_alert_list', json.dumps(alert))
        self.redis.client.ltrim('ueba_alert_list', 0, 999)
        # Increment alert counter
        self.redis.increment_stat('ueba_alerts_total')
        
        print(f"🚨 UEBA ALERT: High-risk behavior detected for {user_id} (score: {result['anomaly_score']:.2f})")
    
    def get_user_risk_profile(self, user_id: str) -> Dict:
        """Get complete risk profile for a user"""
        
        # Get risk score
        risk_data = self.redis.client.get(f"ueba:risk:{user_id}")
        current_risk = json.loads(risk_data) if risk_data else {'score': 0, 'level': 'INFO'}
        
        # Get baseline
        baseline = self.user_baseline.get_baseline(user_id)
        
        # Get recent anomalies
        anomalies = self.redis.client.lrange(f"ueba:anomalies:{user_id}", 0, 19)
        
        # Calculate trend
        trend = self._calculate_risk_trend(user_id)
        
        return {
            'user_id': user_id,
            'current_risk_score': current_risk['score'],
            'current_risk_level': current_risk['level'],
            'baseline_exists': baseline is not None,
            'baseline_samples': baseline.get('samples', 0) if baseline else 0,
            'anomaly_count': len(anomalies),
            'recent_anomalies': [json.loads(a) for a in anomalies[:5]] if anomalies else [],
            'risk_trend': trend,
            'peer_comparison': self.peer_group.get_user_peer_status(user_id)
        }
    
    def _calculate_risk_trend(self, user_id: str) -> str:
        """Calculate risk trend (increasing, decreasing, stable)"""
        anomalies = self.redis.client.lrange(f"ueba:anomalies:{user_id}", 0, 9)
        
        if len(anomalies) < 5:
            return 'INSUFFICIENT_DATA'
        
        scores = []
        for a in anomalies[:5]:
            try:
                data = json.loads(a)
                scores.append(data.get('anomaly_score', 0))
            except:
                continue
        
        if len(scores) >= 2:
            if scores[0] > scores[-1] * 1.2:
                return 'INCREASING'
            elif scores[0] < scores[-1] * 0.8:
                return 'DECREASING'
        
        return 'STABLE'
    
    def get_high_risk_users(self, limit: int = 20) -> List[Dict]:
        """Get users with highest risk scores"""
        high_risk = []
        
        # Get all user risk keys
        risk_keys = self.redis.client.keys("ueba:risk:*")
        
        for key in risk_keys:
            try:
                user_id = key.replace("ueba:risk:", "")
                risk_data = self.redis.client.get(key)
                if risk_data:
                    risk = json.loads(risk_data)
                    score = risk.get('score', 0)
                    level = risk.get('level', 'INFO')
                    
                    # Get anomaly count
                    anomalies = self.redis.client.lrange(f"ueba:anomalies:{user_id}", 0, 99)
                    
                    high_risk.append({
                        'user_id': user_id,
                        'risk_score': score,
                        'risk_level': level,
                        'anomaly_count': len(anomalies),
                        'risk_trend': self._calculate_risk_trend(user_id)
                    })
            except Exception as e:
                print(f"   ⚠️ Error processing {key}: {e}")
        
        # Sort by risk score
        high_risk.sort(key=lambda x: x['risk_score'], reverse=True)
        
        return high_risk[:limit]
    
    def get_ueba_statistics(self) -> Dict:
        """Get UEBA system statistics"""
        try:
            # Get all risk keys
            risk_keys = self.redis.client.keys("ueba:risk:*")
            
            # Get alerts count
            alert_count = self.redis.client.llen('ueba_alerts')
            if alert_count == 0:
                alert_count = self.redis.client.llen('ueba_global_alerts')
            
            # Count risk levels
            risk_levels = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
            high_risk_count = 0
            
            for key in risk_keys:
                risk_data = self.redis.client.get(key)
                if risk_data:
                    try:
                        risk = json.loads(risk_data)
                        level = risk.get('level', 'INFO')
                        risk_levels[level] = risk_levels.get(level, 0) + 1
                        if level in ['CRITICAL', 'HIGH']:
                            high_risk_count += 1
                    except:
                        pass
            
            # Also get stats from Redis counters
            total_analyses = self.redis.get_stat('ueba_total_analyses') or 0
            total_alerts = self.redis.get_stat('ueba_alerts_total') or 0
            
            return {
                'total_users_monitored': len(risk_keys),
                'total_alerts': max(alert_count, total_alerts),
                'total_analyses': total_analyses,
                'risk_distribution': risk_levels,
                'high_risk_count': high_risk_count
            }
        except Exception as e:
            print(f"Error getting UEBA stats: {e}")
            return {
                'total_users_monitored': 0,
                'total_alerts': 0,
                'total_analyses': 0,
                'risk_distribution': {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0},
                'high_risk_count': 0
            }
    
    def batch_analyze(self, hours: int = 24):
        """Batch analyze all user activities in time window"""
        # Get all alerts in time window
        cutoff = datetime.now() - timedelta(hours=hours)
        alerts = self.redis.get_recent_alerts(5000)
        
        # Group by user (source IP)
        user_activities = defaultdict(list)
        
        for alert in alerts:
            try:
                alert_time = datetime.fromisoformat(alert['timestamp'])
                if alert_time > cutoff:
                    user_activities[alert.get('src_ip', 'unknown')].append(alert)
            except:
                continue
        
        # Analyze each user
        results = []
        for user_id, activities in user_activities.items():
            if len(activities) >= 2:  # Minimum 2 activities for analysis
                for activity in activities[:10]:  # Analyze last 10 activities
                    try:
                        result = self.analyze_user_activity(user_id, activity)
                        results.append(result)
                    except Exception as e:
                        print(f"   ⚠️ Error analyzing {user_id}: {e}")
        
        return results