"""
Threat Intelligence Integration with VirusTotal API
"""
import requests
import json
import time
from datetime import datetime, timedelta
from collections import defaultdict
import os
from dotenv import load_dotenv

load_dotenv()

class ThreatIntelligence:
    def __init__(self, redis_client):
        self.redis = redis_client
        self.vt_api_key = os.getenv('VIRUSTOTAL_API_KEY', '')
        self.vt_enabled = bool(self.vt_api_key)
        
        # Rate limiting
        self.last_api_call = 0
        self.min_call_interval = 15  # VirusTotal free tier: 4 calls/minute
        
        # Cache TTL
        self.cache_ttl = 86400  # 24 hours
        
        if self.vt_enabled:
            print(f"🔍 VirusTotal integration enabled")
        else:
            print("⚠️ VirusTotal API key not set. Add VIRUSTOTAL_API_KEY to .env")
    
    def check_ip_reputation(self, ip):
        """Check IP reputation against VirusTotal"""
        if not self.vt_enabled:
            return None
        
        # Check cache first
        cached = self.redis.get_ip_reputation(ip)
        if cached:
            print(f"📦 Using cached reputation for {ip}")
            return cached
        
        # Rate limiting
        now = time.time()
        if now - self.last_api_call < self.min_call_interval:
            wait_time = self.min_call_interval - (now - self.last_api_call)
            print(f"⏳ Rate limiting: waiting {wait_time:.1f}s")
            time.sleep(wait_time)
        
        try:
            print(f"🔍 Querying VirusTotal for {ip}...")
            url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
            headers = {
                "accept": "application/json",
                "x-apikey": self.vt_api_key
            }
            
            response = requests.get(url, headers=headers)
            self.last_api_call = time.time()
            
            if response.status_code == 200:
                data = response.json()
                
                # Extract relevant info
                attributes = data.get('data', {}).get('attributes', {})
                last_analysis = attributes.get('last_analysis_stats', {})
                
                reputation_data = {
                    'ip': ip,
                    'malicious': last_analysis.get('malicious', 0),
                    'suspicious': last_analysis.get('suspicious', 0),
                    'harmless': last_analysis.get('harmless', 0),
                    'undetected': last_analysis.get('undetected', 0),
                    'country': attributes.get('country', 'Unknown'),
                    'asn': attributes.get('asn', 'Unknown'),
                    'as_owner': attributes.get('as_owner', 'Unknown'),
                    'last_analysis_date': attributes.get('last_analysis_date', ''),
                    'reputation': attributes.get('reputation', 0),
                    'tags': attributes.get('tags', []),
                    'timestamp': datetime.now().isoformat()
                }
                
                # Calculate threat score
                total_votes = (reputation_data['malicious'] + 
                              reputation_data['suspicious'] + 
                              reputation_data['harmless'] + 
                              reputation_data['undetected'])
                
                if total_votes > 0:
                    threat_score = (reputation_data['malicious'] * 1.0 + 
                                   reputation_data['suspicious'] * 0.5) / total_votes
                else:
                    threat_score = 0
                
                reputation_data['threat_score'] = threat_score
                
                # Cache the result
                self.redis.cache_ip_reputation(ip, reputation_data, ttl_hours=24)
                
                # Auto-block if highly malicious
                if threat_score > 0.7:
                    print(f"🚨 Highly malicious IP detected: {ip} (score: {threat_score:.2f})")
                    self.redis.add_to_blacklist(ip, f"VirusTotal: {reputation_data['malicious']} malicious detections")
                
                return reputation_data
            
            elif response.status_code == 429:
                print("⚠️ VirusTotal rate limit exceeded")
                return {'error': 'rate_limited'}
            else:
                print(f"❌ VirusTotal error: {response.status_code}")
                return None
                
        except Exception as e:
            print(f"❌ Error checking IP reputation: {e}")
            return None
    
    def enrich_alert_with_threat_intel(self, alert):
        """Add threat intelligence data to alert"""
        src_ip = alert.get('src_ip')
        dst_ip = alert.get('dst_ip')
        
        enriched = alert.copy()
        
        # Check source IP
        if src_ip and not src_ip.startswith(('10.', '192.168.', '172.')):
            src_intel = self.check_ip_reputation(src_ip)
            if src_intel:
                enriched['src_intel'] = src_intel
        
        # Check destination IP
        if dst_ip and not dst_ip.startswith(('10.', '192.168.', '172.')):
            dst_intel = self.check_ip_reputation(dst_ip)
            if dst_intel:
                enriched['dst_intel'] = dst_intel
        
        return enriched
    
    def get_threat_summary(self):
        """Get summary of threat intelligence data"""
        # Get all cached IP reputations
        ip_keys = self.redis.client.keys("ip_rep:*")
        summary = {
            'total_checked': len(ip_keys),
            'malicious': 0,
            'suspicious': 0,
            'harmless': 0,
            'top_threats': []
        }
        
        for key in ip_keys:
            data = self.redis.get_ip_reputation(key.replace('ip_rep:', ''))
            if data:
                if data.get('malicious', 0) > 0:
                    summary['malicious'] += 1
                    if data['malicious'] > 5:  # Highly malicious
                        summary['top_threats'].append({
                            'ip': data['ip'],
                            'malicious': data['malicious'],
                            'country': data.get('country', 'Unknown')
                        })
                elif data.get('suspicious', 0) > 0:
                    summary['suspicious'] += 1
                else:
                    summary['harmless'] += 1
        
        # Sort top threats
        summary['top_threats'] = sorted(
            summary['top_threats'], 
            key=lambda x: x['malicious'], 
            reverse=True
        )[:10]
        
        return summary