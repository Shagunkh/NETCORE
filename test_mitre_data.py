#!/usr/bin/env python
"""
Test Script for MITRE ATT&CK Data
Checks all MITRE-related data in Redis and API endpoints
"""
import sys
import os
import json
import requests
from datetime import datetime, timedelta

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app.redis_client import RedisClient
from app.phase2.mitre_mapper import MITREMapper
from app.phase2.kill_chain import KillChainTracker

class MITRETest:
    def __init__(self):
        self.redis = RedisClient()
        self.mitre_mapper = MITREMapper(self.redis)
        self.kill_chain = KillChainTracker(self.redis)
        self.api_base = "http://localhost:8000/api"
    
    def test_redis_data(self):
        """Test MITRE data in Redis"""
        print("\n" + "="*70)
        print("📊 TEST 1: MITRE Data in Redis")
        print("="*70)
        
        # Check for alerts with MITRE data
        alerts = self.redis.get_recent_alerts(100)
        mitre_alerts = [a for a in alerts if a.get('mitre_technique_id')]
        
        print(f"\n📋 Total Recent Alerts: {len(alerts)}")
        print(f"🎯 Alerts with MITRE Mapping: {len(mitre_alerts)}")
        
        if mitre_alerts:
            print("\n📊 MITRE Mapped Alerts:")
            for alert in mitre_alerts[:10]:
                print(f"   🎯 {alert.get('mitre_technique_id')} - {alert.get('mitre_technique_name')}")
                print(f"      Source: {alert.get('src_ip')} -> {alert.get('dst_ip')}")
                print(f"      Score: {alert.get('anomaly_score', 0):.2f}")
                print(f"      Time: {alert.get('timestamp')}")
                print()
        
        # Check MITRE technique stats
        print("\n📊 MITRE Technique Statistics:")
        stats = self.mitre_mapper.get_technique_stats()
        if stats:
            for technique_id, data in list(stats.items())[:10]:
                print(f"   {technique_id}: {data['count']} detections")
        else:
            print("   No technique statistics found")
        
        return mitre_alerts
    
    def test_mitre_mapping(self):
        """Test MITRE mapping functionality"""
        print("\n" + "="*70)
        print("📊 TEST 2: MITRE Mapping Functionality")
        print("="*70)
        
        # Test with sample alerts
        test_alerts = [
            {
                'threat_level': 'HIGH',
                'anomaly_score': 0.85,
                'src_ip': '10.87.13.59',
                'dst_ip': '45.155.205.233',
                'dst_port': 443,
                'src_port': 50000,
                'dl_enhanced': True
            },
            {
                'threat_level': 'MEDIUM',
                'anomaly_score': 0.65,
                'src_ip': '10.87.13.59',
                'dst_ip': '185.125.190.56',
                'dst_port': 53,
                'src_port': 50001
            },
            {
                'threat_level': 'LOW',
                'anomaly_score': 0.55,
                'src_ip': '10.87.13.59',
                'dst_ip': '52.23.111.175',
                'dst_port': 22,
                'src_port': 50002
            }
        ]
        
        print("\n🎯 Testing MITRE Mapping on Sample Alerts:")
        for i, alert in enumerate(test_alerts):
            mapped = self.mitre_mapper.map_alert(alert)
            print(f"\n   Alert {i+1}:")
            print(f"      Original: {alert['src_ip']} -> {alert['dst_ip']}:{alert['dst_port']}")
            print(f"      MITRE Technique: {mapped.get('mitre_technique_id')} - {mapped.get('mitre_technique_name')}")
            print(f"      MITRE Tactic: {mapped.get('mitre_tactic_name')}")
            print(f"      Kill Chain Phase: {mapped.get('kill_chain_phase')}")
            print(f"      Confidence: {mapped.get('mitre_confidence', 0):.2f}")
    
    def test_tactic_matrix(self):
        """Test MITRE tactic matrix"""
        print("\n" + "="*70)
        print("📊 TEST 3: MITRE Tactic Matrix")
        print("="*70)
        
        matrix = self.mitre_mapper.get_tactic_matrix()
        
        print("\n📊 MITRE ATT&CK Matrix (Tactics with detections):")
        for tactic_id, tactic_data in matrix.items():
            if tactic_data['total_count'] > 0:
                print(f"\n   {tactic_id}: {tactic_data['name']}")
                print(f"      Total Detections: {tactic_data['total_count']}")
                print(f"      Techniques: {len(tactic_data['techniques'])}")
                for tech_id, tech_data in list(tactic_data['techniques'].items())[:3]:
                    print(f"         - {tech_id}: {tech_data['count']} detections")
    
    def test_attack_summary(self):
        """Test attack pattern summary"""
        print("\n" + "="*70)
        print("📊 TEST 4: Attack Pattern Summary")
        print("="*70)
        
        summary = self.mitre_mapper.get_attack_pattern_summary()
        
        print(f"\n🎯 Attack Pattern Summary:")
        print(f"   Total Alerts Analyzed: {summary.get('total_alerts', 0)}")
        print(f"   MITRE Coverage:")
        print(f"      Techniques Detected: {summary.get('mitre_coverage', {}).get('techniques_detected', 0)}")
        print(f"      Tactics Detected: {summary.get('mitre_coverage', {}).get('tactics_detected', 0)}")
        
        print(f"\n   Top MITRE Techniques:")
        for tech in summary.get('top_techniques', [])[:10]:
            print(f"      {tech['technique_id']}: {tech['count']} detections")
        
        print(f"\n   Tactics Distribution:")
        for tactic, count in summary.get('tactics_distribution', {}).items():
            if count > 0:
                print(f"      {tactic}: {count}")
        
        print(f"\n   Kill Chain Progress:")
        for phase, count in summary.get('kill_chain_progress', {}).items():
            if count > 0:
                print(f"      {phase}: {count}")
    
    def test_kill_chain(self):
        """Test kill chain tracking"""
        print("\n" + "="*70)
        print("📊 TEST 5: Kill Chain Tracking")
        print("="*70)
        
        # Track a specific IP
        test_ip = "45.155.205.233"
        print(f"\n🎯 Tracking Attacker: {test_ip}")
        
        campaign = self.kill_chain.track_attacker(test_ip)
        print(f"   Current Phase: {campaign.get('current_phase', 'Unknown')}")
        print(f"   Completed Phases: {campaign.get('completed_phases', [])}")
        print(f"   Progression: {campaign.get('progression_percentage', 0):.1f}%")
        print(f"   Total Alerts: {campaign.get('alerts_count', 0)}")
        
        # Get active campaigns
        print("\n🎯 Active Campaigns:")
        campaigns = self.kill_chain.get_active_campaigns()
        if campaigns:
            for c in campaigns[:5]:
                print(f"   {c['ip']}: {c['current_phase']} - {c['progression_percentage']:.1f}% complete")
        else:
            print("   No active campaigns found")
    
    def test_api_endpoints(self):
        """Test MITRE API endpoints"""
        print("\n" + "="*70)
        print("📊 TEST 6: MITRE API Endpoints")
        print("="*70)
        
        endpoints = [
            ("/api/mitre/matrix", "MITRE Matrix"),
            ("/api/mitre/techniques", "Technique Stats"),
            ("/api/mitre/summary", "Attack Summary"),
            ("/api/mitre/campaigns", "Active Campaigns"),
            ("/api/mitre/track/45.155.205.233", "Track Attacker")
        ]
        
        for endpoint, name in endpoints:
            try:
                response = requests.get(f"{self.api_base}{endpoint}", timeout=5)
                if response.status_code == 200:
                    data = response.json()
                    print(f"\n✅ {name}:")
                    if isinstance(data, dict):
                        if 'total_alerts' in data:
                            print(f"   Total Alerts: {data.get('total_alerts', 0)}")
                        if 'mitre_coverage' in data:
                            print(f"   MITRE Coverage: {data.get('mitre_coverage', {})}")
                        if len(data) > 0:
                            print(f"   Data Keys: {list(data.keys())[:5]}")
                    elif isinstance(data, list):
                        print(f"   Items Count: {len(data)}")
                        if data:
                            print(f"   First Item: {data[0] if data else 'None'}")
                else:
                    print(f"❌ {name}: HTTP {response.status_code}")
            except Exception as e:
                print(f"❌ {name}: Connection error - {e}")
    
    def test_redis_keys(self):
        """Check MITRE-related Redis keys"""
        print("\n" + "="*70)
        print("📊 TEST 7: MITRE Redis Keys")
        print("="*70)
        
        patterns = [
            "mitre:*",
            "kill_chain:*",
            "*mitre*",
            "*kill_chain*"
        ]
        
        for pattern in patterns:
            keys = self.redis.client.keys(pattern)
            if keys:
                print(f"\n🔑 Keys matching '{pattern}': {len(keys)}")
                for key in keys[:10]:
                    print(f"   {key}")
    
    def run_all_tests(self):
        """Run all tests"""
        print("\n" + "="*70)
        print("🎯 MITRE ATT&CK DATA TEST SUITE")
        print("="*70)
        print("\nThis test suite will check all MITRE-related data in your system.")
        
        # Test Redis connection
        if not self.redis.test_connection():
            print("\n❌ Redis connection failed. Please start Redis.")
            return
        
        # Run all tests
        self.test_redis_data()
        self.test_mitre_mapping()
        self.test_tactic_matrix()
        self.test_attack_summary()
        self.test_kill_chain()
        self.test_api_endpoints()
        self.test_redis_keys()
        
        print("\n" + "="*70)
        print("✅ MITRE ATT&CK TEST COMPLETE!")
        print("="*70)

def main():
    tester = MITRETest()
    tester.run_all_tests()

if __name__ == "__main__":
    main()