"""
Cryptographic Audit Engine for TLS/SSL
Extracts handshake metadata and evaluates encryption strength
"""
from scapy.all import *
from scapy.layers.tls.all import *
from datetime import datetime
import json

class TLSAnalyzer:
    def __init__(self, redis_client):
        self.redis = redis_client
        
        # Mapping for common cipher suites (Hex to Human-readable)
        self.cipher_map = {
            0x0004: "TLS_RSA_WITH_RC4_128_MD5",
            0x0005: "TLS_RSA_WITH_RC4_128_SHA",
            0x000a: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
            0x002f: "TLS_RSA_WITH_AES_128_CBC_SHA",
            0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
            0x009c: "TLS_RSA_WITH_AES_128_GCM_SHA256",
            0x009d: "TLS_RSA_WITH_AES_256_GCM_SHA384",
            0xc02b: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            0xc02c: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            0xc02f: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            0xc030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            0x1301: "TLS_AES_128_GCM_SHA256",
            0x1302: "TLS_AES_256_GCM_SHA384",
            0x1303: "TLS_CHACHA20_POLY1305_SHA256"
        }
        
        # Weak ciphers (outdated or insecure)
        self.weak_ciphers = [
            'RC4', 'MD5', 'DES', '3DES', 'EXPORT', 'NULL', 'ANON'
        ]
        
        # Weak protocol versions
        self.weak_versions = [0x0300, 0x0301, 0x0302] # SSLv3, TLS 1.0, 1.1
        
        self.version_names = {
            0x0300: "SSLv3",
            0x0301: "TLS 1.0",
            0x0302: "TLS 1.1",
            0x0303: "TLS 1.2",
            0x0304: "TLS 1.3"
        }

    def analyze_handshake(self, pkt, src_ip, dst_ip):
        """Analyze a TLS handshake packet"""
        if not pkt.haslayer(TLS):
            return

        # 1. Analyze ClientHello (Cipher Suite Proposals)
        if pkt.haslayer(TLSClientHello):
            ch = pkt.getlayer(TLSClientHello)
            version = ch.version
            
            # Record Version Stat
            v_name = self.version_names.get(version, f"Unknown ({hex(version)})")
            self.redis.increment_stat(f"tls_version:{v_name}")
            
            # Check for weak version
            if version in self.weak_versions:
                self._record_weak_crypto(src_ip, dst_ip, "WEAK_PROTOCOL", f"Outdated protocol version detected: {v_name}")

        # 2. Analyze ServerHello (Negotiated Cipher Suite)
        if pkt.haslayer(TLSServerHello):
            sh = pkt.getlayer(TLSServerHello)
            cipher = sh.cipher
            version = sh.version
            
            # Get readable name from map or use hex
            cipher_name = self.cipher_map.get(cipher, f"0x{cipher:04x}")
            self.redis.increment_stat(f"tls_cipher:{cipher_name}")
            
            # Check if negotiated cipher is weak
            if any(weak in cipher_name for weak in self.weak_ciphers):
                self._record_weak_crypto(src_ip, dst_ip, "WEAK_CIPHER", f"Insecure negotiated cipher: {cipher_name}")

        # 3. Analyze Certificate
        if pkt.haslayer(TLSCertificate):
            # Increment cert check stat
            self.redis.increment_stat("tls_certs_audited")

    def _record_weak_crypto(self, src_ip, dst_ip, category, description):
        """Record a weak cryptography finding in Redis"""
        finding = {
            'timestamp': datetime.now().isoformat(),
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'category': category,
            'description': description,
            'severity': 'HIGH' if 'PROTOCOL' in category else 'MEDIUM'
        }
        
        # Store in a list of crypto alerts
        self.redis.binary_client.lpush('crypto_alerts', json.dumps(finding))
        self.redis.binary_client.ltrim('crypto_alerts', 0, 99)
        
        # Increment violation counter
        self.redis.increment_stat("crypto_violations")
        
    def get_crypto_stats(self):
        """Aggregate stats for the dashboard"""
        try:
            # self.redis.client has decode_responses=True — keys are already strings

            # 1. Version distribution — scan for any recorded versions
            versions = {}
            version_keys = self.redis.client.keys("stats:tls_version:*")
            for key in version_keys:
                name = key.replace("stats:tls_version:", "")
                count = self.redis.get_stat(f"tls_version:{name}")
                if count > 0:
                    versions[name] = count

            # 2. Top Ciphers — scan for any recorded cipher suites
            ciphers = {}
            cipher_keys = self.redis.client.keys("stats:tls_cipher:*")
            for key in cipher_keys:
                name = key.replace("stats:tls_cipher:", "")
                count = self.redis.get_stat(f"tls_cipher:{name}")
                if count > 0:
                    ciphers[name] = count

            # 3. Recent Alerts — stored as JSON bytes in binary_client
            alerts_raw = self.redis.binary_client.lrange('crypto_alerts', 0, 9)
            alerts = [json.loads(a) for a in alerts_raw]

            return {
                'versions': versions,
                'ciphers': ciphers,
                'alerts': alerts,
                'total_audited': self.redis.get_stat("tls_certs_audited") or 0,
                'total_violations': self.redis.get_stat("crypto_violations") or 0
            }
        except Exception as e:
            print(f"❌ Error getting crypto stats: {e}")
            import traceback; traceback.print_exc()
            return {
                'versions': {},
                'ciphers': {},
                'alerts': [],
                'total_audited': 0,
                'total_violations': 0
            }
