import re
import math
from datetime import datetime

class DNSecurity:
    def __init__(self, redis_client, threat_intel):
        self.redis = redis_client
        self.threat_intel = threat_intel
        self.dga_patterns = [
            r'^[a-z0-9]{12,24}\.com$',  # Common DGA pattern
            r'^[a-z]{15,30}\.(org|net|info)$'
        ]
        self.suspicious_tlds = ['.xyz', '.click', '.tk', '.pw', '.cc', '.surf']

    def extract_domain(self, payload):
        """Parse DNS query and extract domain name"""
        patterns = [
            r'([a-zA-Z0-9_][a-zA-Z0-9\-_]{0,62}\.)+[a-zA-Z]{2,}',  # Standard domain (relaxed for underscores)
            r'query\s+(\S+\.\S+)',  # DNS query format
            r'name=([^\s&]+)'  # URL parameter format
        ]
        
        for pattern in patterns:
            match = re.search(pattern, str(payload), re.IGNORECASE)
            if match:
                return match.group(1) if match.lastindex and not pattern.startswith(r'([a-zA-Z0-9') else match.group(0)
        return None

    def calculate_entropy(self, text):
        """Shannon entropy - higher means more random"""
        if not text:
            return 0
        
        entropy = 0
        for char in set(text):
            p = text.count(char) / len(text)
            entropy -= p * math.log2(p)
        
        return entropy

    def detect_dns_tunneling(self, domain):
        """Detect data exfiltration via DNS"""
        subdomain = domain.split('.')[0] if '.' in domain else domain
        
        # Indicator 1: Very long subdomain (>40 chars)
        if len(subdomain) > 40:
            return {
                'detected': True,
                'type': 'DNS_TUNNELING',
                'reason': 'Excessive subdomain length',
                'severity': 'CRITICAL',
                'score': 0.95
            }
        
        # Indicator 2: High entropy (>4.5)
        entropy = self.calculate_entropy(subdomain)
        if entropy > 4.5:
            return {
                'detected': True,
                'type': 'DNS_TUNNELING',
                'reason': f'High entropy domain (entropy: {entropy:.2f})',
                'severity': 'CRITICAL',
                'score': 0.9
            }
        
        # Indicator 3: Base64 encoding pattern
        if re.match(r'^[A-Za-z0-9+/]+={0,2}$', subdomain) and len(subdomain) > 16:
            return {
                'detected': True,
                'type': 'DNS_TUNNELING',
                'reason': 'Base64 encoded data detected',
                'severity': 'CRITICAL',
                'score': 0.98
            }
        
        return {'detected': False}

    def detect_dga(self, domain):
        """Detect Domain Generation Algorithm"""
        subdomain = domain.split('.')[0] if '.' in domain else domain
        
        # Consonant ratio check
        consonants = sum(1 for c in subdomain.lower() if c in 'bcdfghjklmnpqrstvwxyz')
        if len(subdomain) > 0 and (consonants / len(subdomain)) > 0.8:
            return {
                'detected': True,
                'type': 'DGA',
                'reason': 'High consonant ratio (randomness)',
                'severity': 'HIGH',
                'score': 0.85
            }
            
        # Regex DGA checks
        for pattern in self.dga_patterns:
            if re.match(pattern, domain):
                return {
                'detected': True,
                'type': 'DGA',
                'reason': 'Matches known DGA pattern',
                'severity': 'HIGH',
                'score': 0.88
            }
                
        return {'detected': False}

    def detect_typosquatting(self, domain):
        """Basic Typosquatting detection"""
        top_domains = ['google.com', 'facebook.com', 'amazon.com', 'microsoft.com', 'apple.com']
        
        domain_lower = domain.lower()
        if '0' in domain_lower or '1' in domain_lower or 'faceboook' in domain_lower:
            normalized = domain_lower.replace('0', 'o').replace('1', 'l')
            if normalized in top_domains or 'faceboook' in domain_lower:
                return {
                    'detected': True,
                    'type': 'TYPOSQUATTING',
                    'reason': f'Mimics popular domain',
                    'severity': 'MEDIUM',
                    'score': 0.75
                }
        return {'detected': False}

    def analyze_dns_query(self, flow):
        """Analyze a DNS flow and return detected threats"""
        print(f"🔥 DNS FLOW RECEIVED: {flow}")
        threats = []
        payload = flow.get('payload', '')
        
        if not payload:
            return threats
            
        domain = self.extract_domain(payload)
        if not domain:
            return threats
            
        print(f"🔍 DNS Payload: {payload}")
        print(f"🔍 Extracted Domain: {domain}")
        print(f"🔥 DNS HIT: {domain}")
            
        # Add a domain entry stat for the dashboard
        self.redis.increment_stat('total_dns_queries')
            
        # Check suspicious TLDs
        if any(domain.endswith(tld) for tld in self.suspicious_tlds):
            threats.append({
                'type': 'SUSPICIOUS_TLD',
                'severity': 'MEDIUM',
                'domain': domain,
                'mitre_technique': 'T1568',
                'reason': f'Suspicious TLD used: {domain}',
                'score': 0.65
            })

        # Check Tunneling
        tun_res = self.detect_dns_tunneling(domain)
        if tun_res['detected']:
            threats.append({
                'type': tun_res['type'],
                'severity': tun_res['severity'],
                'domain': domain,
                'mitre_technique': 'T1572',
                'reason': tun_res['reason'],
                'score': tun_res['score']
            })
            
        # Check DGA
        dga_res = self.detect_dga(domain)
        if dga_res['detected']:
            threats.append({
                'type': dga_res['type'],
                'severity': dga_res['severity'],
                'domain': domain,
                'mitre_technique': 'T1568',
                'reason': dga_res['reason'],
                'score': dga_res['score']
            })
            
        # Check Typosquatting
        typo_res = self.detect_typosquatting(domain)
        if typo_res['detected']:
            threats.append({
                'type': typo_res['type'],
                'severity': typo_res['severity'],
                'domain': domain,
                'mitre_technique': 'T1566',
                'reason': typo_res['reason'],
                'score': typo_res['score']
            })
            
        return threats
