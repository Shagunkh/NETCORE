# app/compliance/critical_assets.py
"""
Critical Asset Management
Auto-discovery and manual configuration of critical servers
"""
import json
import os
from datetime import datetime
from typing import Dict, List, Set, Optional
from collections import defaultdict
import re

class CriticalAssetManager:
    """
    Manages critical assets for compliance monitoring
    Auto-discovers assets from network traffic and allows manual configuration
    """
    
    # Asset type categories
    ASSET_TYPES = {
        'database_servers': {
            'name': 'Database Servers',
            'description': 'Servers hosting databases with sensitive data',
            'ports': [3306, 5432, 1433, 27017, 6379, 9042, 9200],
            'services': ['MySQL', 'PostgreSQL', 'MSSQL', 'MongoDB', 'Redis', 'Cassandra', 'Elasticsearch']
        },
        'web_servers': {
            'name': 'Web Servers',
            'description': 'Public-facing web and application servers',
            'ports': [80, 443, 8080, 8443, 3000, 5000, 8000],
            'services': ['HTTP', 'HTTPS', 'Nginx', 'Apache', 'Node.js', 'Python', 'Java']
        },
        'authentication_servers': {
            'name': 'Authentication Servers',
            'description': 'Identity and access management servers',
            'ports': [389, 636, 88, 464, 3268, 3269],
            'services': ['LDAP', 'LDAPS', 'Kerberos', 'Active Directory']
        },
        'sensitive_data_servers': {
            'name': 'Sensitive Data Servers',
            'description': 'Servers handling PII, PHI, or payment data',
            'ports': [],
            'services': []
        },
        'payment_servers': {
            'name': 'Payment Servers',
            'description': 'Payment processing and gateway servers',
            'ports': [443, 8443],
            'services': ['Payment Gateway', 'PCI-DSS Environment']
        },
        'high_risk_assets': {
            'name': 'High Risk Assets',
            'description': 'Assets identified as high risk by UEBA',
            'ports': [],
            'services': []
        }
    }
    
    def __init__(self, redis_client):
        """
        Initialize Critical Asset Manager
        
        Args:
            redis_client: Redis client instance
        """
        self.redis = redis_client
        self.critical_assets = {}
        self._load_config()
    
    def _load_config(self):
        """Load critical assets from Redis and config file"""
        # Try to load from Redis first
        assets_data = self.redis.client.get('critical_assets_config')
        if assets_data:
            self.critical_assets = json.loads(assets_data)
            print(f"   📋 Loaded {sum(len(v) for v in self.critical_assets.values())} critical assets from Redis")
        else:
            # Try to load from config file
            config_path = os.path.join('config', 'critical_assets.json')
            if os.path.exists(config_path):
                try:
                    with open(config_path, 'r') as f:
                        self.critical_assets = json.load(f)
                    self._save_to_redis()
                    print(f"   📋 Loaded {sum(len(v) for v in self.critical_assets.values())} critical assets from config file")
                except Exception as e:
                    print(f"   ⚠️ Failed to load config file: {e}")
                    self._init_empty_config()
            else:
                self._init_empty_config()
    
    def _init_empty_config(self):
        """Initialize empty configuration"""
        self.critical_assets = {
            'database_servers': [],
            'web_servers': [],
            'authentication_servers': [],
            'sensitive_data_servers': [],
            'payment_servers': [],
            'high_risk_assets': []
        }
    
    def _save_to_redis(self):
        """Save critical assets to Redis"""
        try:
            self.redis.client.set('critical_assets_config', json.dumps(self.critical_assets))
        except Exception as e:
            print(f"⚠️ Failed to save critical assets to Redis: {e}")
    
    def auto_discover(self) -> Dict:
        """
        Auto-discover critical assets from network traffic
        
        Returns:
            Dict with auto-discovered assets by type
        """
        discovered = {
            'database_servers': [],
            'web_servers': [],
            'authentication_servers': [],
            'payment_servers': [],
            'sensitive_data_servers': [],
            'high_risk_assets': []
        }
        
        # 1. Detect by ports
        discovered = self._detect_by_ports(discovered)
        
        # 2. Detect by traffic volume
        discovered = self._detect_by_traffic_volume(discovered)
        
        # 3. Detect by attack frequency
        discovered = self._detect_by_attacks(discovered)
        
        # 4. Detect by UEBA risk
        discovered = self._detect_by_ueba_risk(discovered)
        
        # 5. Detect by sensitive data (from DLP alerts)
        discovered = self._detect_by_sensitive_data(discovered)
        
        # Remove duplicates within each category
        for key in discovered:
            discovered[key] = list(set(discovered[key]))
        
        return discovered
    
    def _detect_by_ports(self, discovered: Dict) -> Dict:
        """Detect servers by listening ports"""
        flow_keys = self.redis.client.keys("flow:*")
        
        # Track which IPs are serving on which ports
        ip_ports = defaultdict(set)
        
        for key in flow_keys:
            flow = self.redis.client.hgetall(key)
            dst_ip = flow.get('dst_ip')
            dst_port = flow.get('dst_port')
            
            if dst_ip and dst_port:
                try:
                    ip_ports[dst_ip].add(int(dst_port))
                except ValueError:
                    pass
        
        # Classify based on ports
        for ip, ports in ip_ports.items():
            # Check database ports
            if any(p in self.ASSET_TYPES['database_servers']['ports'] for p in ports):
                discovered['database_servers'].append(ip)
            
            # Check web ports
            if any(p in self.ASSET_TYPES['web_servers']['ports'] for p in ports):
                discovered['web_servers'].append(ip)
            
            # Check authentication ports
            if any(p in self.ASSET_TYPES['authentication_servers']['ports'] for p in ports):
                discovered['authentication_servers'].append(ip)
            
            # Check payment ports (HTTPS usually)
            if 443 in ports:
                discovered['payment_servers'].append(ip)
        
        return discovered
    
    def _detect_by_traffic_volume(self, discovered: Dict) -> Dict:
        """Detect servers by high traffic volume"""
        flow_keys = self.redis.client.keys("flow:*")
        ip_volume = defaultdict(int)
        
        for key in flow_keys:
            flow = self.redis.client.hgetall(key)
            dst_ip = flow.get('dst_ip')
            if dst_ip:
                try:
                    ip_volume[dst_ip] += int(flow.get('byte_count', 0))
                except ValueError:
                    pass
        
        # Calculate threshold (top 10% of traffic)
        if ip_volume:
            volumes = list(ip_volume.values())
            threshold = sorted(volumes, reverse=True)[:max(1, len(volumes) // 10)]
            min_threshold = min(threshold) if threshold else 0
            
            for ip, volume in ip_volume.items():
                if volume > min_threshold:
                    if ip not in discovered['web_servers']:
                        discovered['web_servers'].append(ip)
        
        return discovered
    
    def _detect_by_attacks(self, discovered: Dict) -> Dict:
        """Detect servers by attack frequency"""
        alerts = self.redis.get_recent_alerts(1000)
        attack_counts = defaultdict(int)
        
        for alert in alerts:
            dst_ip = alert.get('dst_ip')
            if dst_ip:
                attack_counts[dst_ip] += 1
        
        # Mark IPs with high attack count as critical
        for ip, count in attack_counts.items():
            if count > 10:  # More than 10 attacks
                if ip not in discovered['high_risk_assets']:
                    discovered['high_risk_assets'].append(ip)
        
        return discovered
    
    def _detect_by_ueba_risk(self, discovered: Dict) -> Dict:
        """Detect high-risk assets from UEBA"""
        risk_keys = self.redis.client.keys("ueba:risk:*")
        
        for key in risk_keys:
            ip = key.replace("ueba:risk:", "")
            risk_data = self.redis.client.get(key)
            if risk_data:
                try:
                    risk = json.loads(risk_data)
                    if risk.get('score', 0) > 0.6:  # High risk threshold
                        discovered['high_risk_assets'].append(ip)
                except:
                    pass
        
        return discovered
    
    def _detect_by_sensitive_data(self, discovered: Dict) -> Dict:
        """Detect servers handling sensitive data"""
        alerts = self.redis.get_recent_alerts(500)
        sensitive_patterns = ['credit', 'ssn', 'password', 'api_key', 'token', 'secret', 'pii', 'phi']
        
        sensitive_servers = set()
        
        for alert in alerts:
            alert_str = str(alert).lower()
            if any(pattern in alert_str for pattern in sensitive_patterns):
                dst_ip = alert.get('dst_ip')
                if dst_ip:
                    sensitive_servers.add(dst_ip)
        
        discovered['sensitive_data_servers'].extend(list(sensitive_servers))
        
        return discovered
    
    def add_asset(self, ip: str, asset_type: str, name: str = None, metadata: Dict = None) -> bool:
        """
        Manually add a critical asset
        
        Args:
            ip: IP address of the asset
            asset_type: Type of asset (must be in ASSET_TYPES)
            name: Friendly name for the asset
            metadata: Additional metadata
        
        Returns:
            True if added successfully
        """
        if asset_type not in self.ASSET_TYPES:
            print(f"⚠️ Invalid asset type: {asset_type}. Must be one of: {list(self.ASSET_TYPES.keys())}")
            return False
        
        if asset_type not in self.critical_assets:
            self.critical_assets[asset_type] = []
        
        if ip in self.critical_assets[asset_type]:
            print(f"⚠️ Asset {ip} already exists in {asset_type}")
            return False
        
        self.critical_assets[asset_type].append(ip)
        
        # Store metadata
        asset_metadata = {
            'ip': ip,
            'name': name or f'Asset_{ip.replace(".", "_")}',
            'type': asset_type,
            'added_by': 'manual',
            'added_at': datetime.now().isoformat(),
            'last_seen': datetime.now().isoformat()
        }
        
        if metadata:
            asset_metadata.update(metadata)
        
        # Store in Redis
        self.redis.client.hset(f'critical_asset:{ip}', mapping=asset_metadata)
        
        # Also add to global set
        self.redis.client.sadd('critical_assets:all', ip)
        
        self._save_to_redis()
        print(f"✅ Added critical asset: {ip} ({self.ASSET_TYPES[asset_type]['name']})")
        
        return True
    
    def remove_asset(self, ip: str, asset_type: str = None) -> bool:
        """
        Remove a critical asset
        
        Args:
            ip: IP address to remove
            asset_type: Specific type to remove from (if None, remove from all)
        
        Returns:
            True if removed successfully
        """
        removed = False
        
        if asset_type:
            if asset_type in self.critical_assets and ip in self.critical_assets[asset_type]:
                self.critical_assets[asset_type].remove(ip)
                removed = True
        else:
            # Remove from all types
            for atype in self.critical_assets:
                if ip in self.critical_assets[atype]:
                    self.critical_assets[atype].remove(ip)
                    removed = True
        
        if removed:
            # Remove metadata
            self.redis.client.delete(f'critical_asset:{ip}')
            self.redis.client.srem('critical_assets:all', ip)
            self._save_to_redis()
            print(f"✅ Removed critical asset: {ip}")
        
        return removed
    
    def update_asset(self, ip: str, name: str = None, metadata: Dict = None) -> bool:
        """
        Update asset metadata
        
        Args:
            ip: IP address of the asset
            name: New name for the asset
            metadata: Additional metadata to update
        
        Returns:
            True if updated successfully
        """
        existing = self.redis.client.hgetall(f'critical_asset:{ip}')
        if not existing:
            return False
        
        if name:
            existing['name'] = name
        
        if metadata:
            existing.update(metadata)
        
        existing['last_updated'] = datetime.now().isoformat()
        
        self.redis.client.hset(f'critical_asset:{ip}', mapping=existing)
        return True
    
    def get_asset(self, ip: str) -> Optional[Dict]:
        """
        Get asset details
        
        Args:
            ip: IP address
        
        Returns:
            Asset details or None
        """
        metadata = self.redis.client.hgetall(f'critical_asset:{ip}')
        if metadata:
            return dict(metadata)
        return None
    
    def get_all_assets(self) -> List[Dict]:
        """
        Get all critical assets with metadata
        
        Returns:
            List of asset dictionaries
        """
        assets = []
        
        for asset_type, ips in self.critical_assets.items():
            for ip in ips:
                metadata = self.redis.client.hgetall(f'critical_asset:{ip}')
                if not metadata:
                    metadata = {}
                
                assets.append({
                    'ip': ip,
                    'type': asset_type,
                    'type_name': self.ASSET_TYPES[asset_type]['name'],
                    'type_description': self.ASSET_TYPES[asset_type]['description'],
                    'name': metadata.get('name', f'Asset_{ip.replace(".", "_")}'),
                    'added_by': metadata.get('added_by', 'auto'),
                    'added_at': metadata.get('added_at', datetime.now().isoformat()),
                    'last_seen': metadata.get('last_seen', 'Never'),
                    'risk_score': float(metadata.get('risk_score', 0)) if metadata.get('risk_score') else 0
                })
        
        # Sort by type and then by IP
        assets.sort(key=lambda x: (x['type'], x['ip']))
        
        return assets
    
    def get_assets_by_type(self, asset_type: str) -> List[str]:
        """
        Get assets of a specific type
        
        Args:
            asset_type: Type of asset
        
        Returns:
            List of IP addresses
        """
        return self.critical_assets.get(asset_type, [])
    
    def get_assets_for_compliance(self, framework: str) -> List[str]:
        """
        Get assets relevant to a specific compliance framework
        
        Args:
            framework: Compliance framework name (PCI_DSS, HIPAA, GDPR, ISO27001)
        
        Returns:
            List of IP addresses
        """
        # Map frameworks to asset types
        framework_mapping = {
            'PCI_DSS': ['database_servers', 'web_servers', 'payment_servers'],
            'HIPAA': ['sensitive_data_servers', 'database_servers'],
            'GDPR': ['sensitive_data_servers', 'authentication_servers', 'database_servers'],
            'ISO27001': ['web_servers', 'database_servers', 'authentication_servers']
        }
        
        relevant_types = framework_mapping.get(framework, [])
        assets = []
        
        for asset_type in relevant_types:
            if asset_type in self.critical_assets:
                assets.extend(self.critical_assets[asset_type])
        
        return list(set(assets))
    
    def update_last_seen(self, ip: str):
        """Update the last_seen timestamp for an asset"""
        metadata = self.redis.client.hgetall(f'critical_asset:{ip}')
        if metadata:
            metadata['last_seen'] = datetime.now().isoformat()
            self.redis.client.hset(f'critical_asset:{ip}', mapping=metadata)
    
    def get_statistics(self) -> Dict:
        """
        Get statistics about critical assets
        
        Returns:
            Statistics dictionary
        """
        assets = self.get_all_assets()
        
        stats = {
            'total_assets': len(assets),
            'by_type': {},
            'by_source': {'auto': 0, 'manual': 0},
            'high_risk_count': 0
        }
        
        for asset in assets:
            # Count by type
            stats['by_type'][asset['type']] = stats['by_type'].get(asset['type'], 0) + 1
            
            # Count by source
            stats['by_source'][asset.get('added_by', 'auto')] = stats['by_source'].get(asset.get('added_by', 'auto'), 0) + 1
            
            # Count high risk
            if asset.get('risk_score', 0) > 0.6:
                stats['high_risk_count'] += 1
        
        return stats
    
    def export_config(self) -> Dict:
        """
        Export current configuration
        
        Returns:
            Complete configuration dictionary
        """
        return {
            'critical_assets': self.critical_assets,
            'asset_types': self.ASSET_TYPES,
            'statistics': self.get_statistics(),
            'exported_at': datetime.now().isoformat()
        }
    
    def import_config(self, config: Dict) -> bool:
        """
        Import configuration from dictionary
        
        Args:
            config: Configuration dictionary
        
        Returns:
            True if imported successfully
        """
        try:
            if 'critical_assets' in config:
                self.critical_assets = config['critical_assets']
                self._save_to_redis()
                
                # Rebuild metadata for existing assets
                for asset_type, ips in self.critical_assets.items():
                    for ip in ips:
                        metadata = self.redis.client.hgetall(f'critical_asset:{ip}')
                        if not metadata:
                            self.redis.client.hset(f'critical_asset:{ip}', mapping={
                                'ip': ip,
                                'name': f'Asset_{ip.replace(".", "_")}',
                                'type': asset_type,
                                'added_by': 'import',
                                'added_at': datetime.now().isoformat()
                            })
                
                return True
        except Exception as e:
            print(f"⚠️ Failed to import config: {e}")
        
        return False