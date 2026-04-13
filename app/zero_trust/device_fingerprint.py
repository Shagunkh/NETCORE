"""
Device fingerprinting for zero-trust
Identifies devices by unique characteristics
"""
import hashlib
import json
from typing import Dict, Optional
import subprocess
import platform
import uuid
import os

class DeviceFingerprinter:
    def __init__(self, redis_client):
        self.redis = redis_client
        self.known_devices = {}
        
    def get_device_fingerprint(self, ip: str, mac: Optional[str] = None) -> Dict:
        """Generate unique fingerprint for device"""
        fingerprint = {}
        
        # MAC Address (primary identifier)
        if mac:
            fingerprint['mac'] = mac
        else:
            # Try to get MAC from ARP cache
            fingerprint['mac'] = self._get_mac_from_arp(ip)
        
        # OS fingerprinting (using passive techniques)
        fingerprint['os'] = self._fingerprint_os(ip)
        
        # Open ports fingerprint
        fingerprint['open_ports'] = self._get_open_ports(ip)
        
        # TLS fingerprint (if HTTPS)
        fingerprint['tls_fingerprint'] = self._get_tls_fingerprint(ip)
        
        # DHCP fingerprint
        fingerprint['dhcp_fingerprint'] = self._get_dhcp_fingerprint(ip)
        
        # Generate device ID
        device_string = f"{fingerprint.get('mac', '')}{fingerprint.get('os', '')}{fingerprint.get('tls_fingerprint', '')}"
        fingerprint['device_id'] = hashlib.sha256(device_string.encode()).hexdigest()[:16]
        
        return fingerprint
    
    def _get_mac_from_arp(self, ip: str) -> str:
        """Get MAC address from ARP cache"""
        try:
            if platform.system() == 'Windows':
                result = subprocess.run(['arp', '-a', ip], capture_output=True, text=True)
                for line in result.stdout.split('\n'):
                    if ip in line:
                        parts = line.split()
                        for part in parts:
                            if '-' in part and len(part) == 17 or ':' in part and len(part) == 17:
                                return part
            else:
                result = subprocess.run(['arp', '-n', ip], capture_output=True, text=True)
                for line in result.stdout.split('\n'):
                    if ip in line:
                        parts = line.split()
                        if len(parts) >= 3:
                            return parts[2]
        except:
            pass
        return "unknown"
    
    def _fingerprint_os(self, ip: str) -> str:
        """Passive OS fingerprinting"""
        # In production, you'd analyze TCP/IP stack quirks
        # For now, use active scanning or return unknown
        try:
            # Try to get from DHCP or DNS
            import socket
            try:
                hostname = socket.gethostbyaddr(ip)[0]
                if 'windows' in hostname.lower():
                    return 'Windows'
                elif 'linux' in hostname.lower():
                    return 'Linux'
                elif 'mac' in hostname.lower():
                    return 'macOS'
            except:
                pass
        except:
            pass
        return 'Unknown'
    
    def _get_open_ports(self, ip: str) -> list:
        """Get commonly open ports"""
        common_ports = [80, 443, 22, 3389, 445, 139]
        open_ports = []
        
        import socket
        for port in common_ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.5)
                result = sock.connect_ex((ip, port))
                if result == 0:
                    open_ports.append(port)
                sock.close()
            except:
                pass
        
        return open_ports
    
    def _get_tls_fingerprint(self, ip: str) -> str:
        """Get TLS certificate fingerprint"""
        try:
            import ssl
            import socket
            context = ssl.create_default_context()
            with socket.create_connection((ip, 443), timeout=2) as sock:
                with context.wrap_socket(sock, server_hostname=ip) as ssock:
                    cert = ssock.getpeercert()
                    if cert:
                        fingerprint = hashlib.sha256(str(cert).encode()).hexdigest()[:16]
                        return fingerprint
        except:
            pass
        return "unknown"
    
    def _get_dhcp_fingerprint(self, ip: str) -> str:
        """
        Get DHCP fingerprint written by DHCPFingerprinter (passive DHCP sniffer).
        Returns a rich device-type string like 'Windows 10 | workstation | 95%'
        or 'unknown' if this IP has never been seen in a DHCP exchange.
        """
        raw = self.redis.client.get(f"dhcp_fingerprint:{ip}")
        if not raw:
            return "unknown"
        try:
            data = json.loads(raw)
            os_    = data.get("os", "Unknown")
            dtype  = data.get("device_type", "unknown")
            conf   = data.get("confidence", 0)
            icon   = data.get("icon", "")
            return f"{icon} {os_} | {dtype} | {conf}% confidence"
        except Exception:
            return raw  # return raw string as fallback

    def get_full_dhcp_info(self, ip: str) -> Optional[Dict]:
        """
        Return the complete DHCP identity record for an IP (set by DHCPFingerprinter).
        Includes: os, device_type, vendor, confidence, hostname, mac, option55, etc.
        """
        raw = self.redis.client.get(f"dhcp_fingerprint:{ip}")
        if not raw:
            return None
        try:
            return json.loads(raw)
        except Exception:
            return None

    
    def register_device(self, ip: str, device_info: Dict):
        """Register a known device"""
        device_key = f"device:{device_info['device_id']}"
        self.redis.client.hset(device_key, mapping=device_info)
        self.redis.client.expire(device_key, 86400)  # 24 hours
        
        # Store IP mapping
        self.redis.client.setex(f"device_ip:{ip}", 86400, device_info['device_id'])
        
        return device_info['device_id']
    
    def verify_device(self, ip: str, mac: Optional[str] = None) -> bool:
        """Verify if device matches known fingerprint"""
        current = self.get_device_fingerprint(ip, mac)
        device_id = self.redis.client.get(f"device_ip:{ip}")
        
        if device_id:
            stored = self.redis.client.hgetall(f"device:{device_id}")
            if stored:
                # Compare critical attributes
                if stored.get('mac') and current.get('mac') and stored['mac'] != current['mac']:
                    return False
                if stored.get('tls_fingerprint') and current.get('tls_fingerprint') != 'unknown':
                    if stored['tls_fingerprint'] != current['tls_fingerprint']:
                        return False
                return True
        
        return False