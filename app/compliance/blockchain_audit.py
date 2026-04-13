# app/compliance/blockchain_audit.py
"""
Blockchain Audit Trail - Immutable, Tamper-Proof Logging for Compliance
Creates an immutable chain of custody for all security events
"""
import json
import hashlib
import time
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
from collections import defaultdict

class BlockchainAudit:
    """
    Blockchain-based audit trail for immutable security event logging
    Each block contains a hash of the previous block, creating a tamper-proof chain
    """
    
    def __init__(self, redis_client):
        """
        Initialize Blockchain Audit Trail
        
        Args:
            redis_client: Redis client instance for storing blockchain
        """
        self.redis = redis_client
        self.chain = []
        self.pending_events = []
        self.block_interval = 60  # Create new block every 60 seconds
        self.last_block_time = None
        self._load_chain()
        
        print("   ✅ Blockchain Audit Trail: Ready")
        print("   ✅ Immutable Event Logging: Active")
        print("   ✅ Chain Integrity Verification: Active")
    
    def _load_chain(self):
        """Load existing blockchain from Redis"""
        try:
            chain_data = self.redis.client.get('audit_blockchain_chain')
            if chain_data:
                self.chain = json.loads(chain_data)
                if self.chain:
                    self.last_block_time = datetime.fromisoformat(self.chain[-1]['timestamp'])
                print(f"   📋 Loaded {len(self.chain)} blocks from audit trail")
            else:
                # Create genesis block
                self._create_genesis_block()
        except Exception as e:
            print(f"   ⚠️ Failed to load blockchain: {e}")
            self._create_genesis_block()
    
    def _create_genesis_block(self):
        """Create the first block in the blockchain"""
        genesis_block = {
            'index': 0,
            'timestamp': datetime.now().isoformat(),
            'event_type': 'GENESIS',
            'data': {
                'message': 'Audit Trail Initialized',
                'version': '1.0',
                'created_by': 'Network IDS'
            },
            'previous_hash': '0' * 64,
            'hash': None
        }
        
        # Calculate genesis hash
        genesis_block['hash'] = self._calculate_hash(genesis_block)
        
        self.chain = [genesis_block]
        self.last_block_time = datetime.now()
        self._save_chain()
        print("   ✅ Genesis block created")
    
    def _save_chain(self):
        """Save blockchain to Redis"""
        try:
            self.redis.client.set('audit_blockchain_chain', json.dumps(self.chain))
            
            # Also store block count for quick stats
            self.redis.client.set('audit_blockchain_blocks', len(self.chain))
        except Exception as e:
            print(f"⚠️ Failed to save blockchain: {e}")
    
    def _calculate_hash(self, block: Dict) -> str:
        """
        Calculate SHA-256 hash of block
        
        Args:
            block: Block dictionary
            
        Returns:
            SHA-256 hash as hex string
        """
        # Create a string representation of relevant block data
        block_string = f"{block['index']}{block['timestamp']}{block['event_type']}{json.dumps(block['data'], sort_keys=True)}{block['previous_hash']}"
        return hashlib.sha256(block_string.encode()).hexdigest()
    
    def _should_create_block(self) -> bool:
        """Check if it's time to create a new block"""
        if not self.last_block_time:
            return True
        
        seconds_since_last = (datetime.now() - self.last_block_time).total_seconds()
        return seconds_since_last >= self.block_interval or len(self.pending_events) >= 100
    
    def _create_block(self):
        """Create a new block from pending events"""
        if not self.pending_events:
            return
        
        previous_block = self.chain[-1]
        
        block = {
            'index': len(self.chain),
            'timestamp': datetime.now().isoformat(),
            'event_type': 'BATCH',
            'data': {
                'events': self.pending_events.copy(),
                'event_count': len(self.pending_events),
                'first_event_time': self.pending_events[0].get('timestamp'),
                'last_event_time': self.pending_events[-1].get('timestamp')
            },
            'previous_hash': previous_block['hash'],
            'hash': None
        }
        
        # Calculate block hash
        block['hash'] = self._calculate_hash(block)
        
        # Add to chain
        self.chain.append(block)
        self.last_block_time = datetime.now()
        self.pending_events = []
        
        # Save to Redis
        self._save_chain()
        
        # Also store block in separate list for quick access
        self.redis.client.lpush('audit_blocks', json.dumps(block))
        self.redis.client.ltrim('audit_blocks', 0, 999)
    
    def record_event(self, event_type: str, data: Dict) -> Dict:
        """
        Record a security event on the blockchain
        
        Args:
            event_type: Type of event (alert, block, configuration_change, etc.)
            data: Event data
            
        Returns:
            Recorded event with hash
        """
        # Create event record
        event = {
            'id': f"{event_type}_{int(time.time() * 1000)}_{len(self.pending_events)}",
            'timestamp': datetime.now().isoformat(),
            'event_type': event_type,
            'data': data,
            'block_index': len(self.chain)  # Will be updated when block is created
        }
        
        # Add to pending events
        self.pending_events.append(event)
        
        # Also store individual event for quick access
        self.redis.client.lpush('audit_events', json.dumps(event))
        self.redis.client.ltrim('audit_events', 0, 9999)
        
        # Create new block if needed
        if self._should_create_block():
            self._create_block()
        
        return event
    
    def record_alert(self, alert: Dict) -> Dict:
        """
        Record an alert on the blockchain
        Convenience method for recording detection alerts
        
        Args:
            alert: Alert dictionary from detection system
            
        Returns:
            Recorded event
        """
        # Extract relevant alert data (avoid storing sensitive info)
        alert_data = {
            'id': alert.get('id'),
            'threat_level': alert.get('threat_level'),
            'anomaly_score': alert.get('anomaly_score'),
            'src_ip': alert.get('src_ip'),
            'dst_ip': alert.get('dst_ip'),
            'mitre_technique': alert.get('mitre_technique_id'),
            'kill_chain_phase': alert.get('kill_chain_phase'),
            'trust_score': alert.get('trust_score')
        }
        
        return self.record_event('ALERT', alert_data)
    
    def record_block_event(self, ip: str, reason: str, action: str) -> Dict:
        """
        Record a block/unblock event on the blockchain
        
        Args:
            ip: IP address that was blocked/unblocked
            reason: Reason for block
            action: 'block' or 'unblock'
            
        Returns:
            Recorded event
        """
        event_data = {
            'ip': ip,
            'reason': reason,
            'action': action
        }
        
        return self.record_event('BLOCK_EVENT', event_data)
    
    def record_configuration_change(self, component: str, change: Dict) -> Dict:
        """
        Record configuration change on the blockchain
        
        Args:
            component: Component that was changed
            change: Change details
            
        Returns:
            Recorded event
        """
        event_data = {
            'component': component,
            'change': change,
            'user': 'system'  # In production, get actual user
        }
        
        return self.record_event('CONFIG_CHANGE', event_data)
    
    def verify_integrity(self) -> Dict:
        """
        Verify blockchain integrity by validating all hashes
        
        Returns:
            Verification result dictionary
        """
        if not self.chain:
            return {
                'valid': False,
                'message': 'Blockchain is empty',
                'total_blocks': 0
            }
        
        for i in range(1, len(self.chain)):
            current = self.chain[i]
            previous = self.chain[i-1]
            
            # Verify hash
            expected_hash = self._calculate_hash(current)
            if current['hash'] != expected_hash:
                return {
                    'valid': False,
                    'corrupted_at': i,
                    'block_index': i,
                    'message': f'Block {i} hash mismatch - tampering detected',
                    'expected_hash': expected_hash,
                    'actual_hash': current['hash'],
                    'total_blocks': len(self.chain)
                }
            
            # Verify link to previous block
            if current['previous_hash'] != previous['hash']:
                return {
                    'valid': False,
                    'corrupted_at': i,
                    'block_index': i,
                    'message': f'Block {i} link to previous block broken',
                    'expected_previous': previous['hash'],
                    'actual_previous': current['previous_hash'],
                    'total_blocks': len(self.chain)
                }
        
        return {
            'valid': True,
            'total_blocks': len(self.chain),
            'first_block': {
                'index': self.chain[0]['index'],
                'timestamp': self.chain[0]['timestamp'],
                'hash': self.chain[0]['hash']
            },
            'last_block': {
                'index': self.chain[-1]['index'],
                'timestamp': self.chain[-1]['timestamp'],
                'hash': self.chain[-1]['hash'],
                'events': len(self.chain[-1].get('data', {}).get('events', []))
            },
            'created_at': self.chain[0]['timestamp'],
            'last_updated': self.chain[-1]['timestamp']
        }
    
    def get_events(self, event_type: str = None, limit: int = 100, 
                   start_time: datetime = None, end_time: datetime = None) -> List[Dict]:
        """
        Get audit events with optional filtering
        
        Args:
            event_type: Filter by event type
            limit: Maximum number of events to return
            start_time: Filter events after this time
            end_time: Filter events before this time
            
        Returns:
            List of events
        """
        events = []
        
        # Get events from Redis list
        events_data = self.redis.client.lrange('audit_events', 0, limit * 2)
        
        for event_data in events_data:
            try:
                event = json.loads(event_data)
                
                # Apply filters
                if event_type and event.get('event_type') != event_type:
                    continue
                
                if start_time:
                    event_time = datetime.fromisoformat(event['timestamp'])
                    if event_time < start_time:
                        continue
                
                if end_time:
                    event_time = datetime.fromisoformat(event['timestamp'])
                    if event_time > end_time:
                        continue
                
                events.append(event)
                
                if len(events) >= limit:
                    break
                    
            except Exception as e:
                print(f"⚠️ Error parsing event: {e}")
                continue
        
        return events
    
    def get_blocks(self, limit: int = 50) -> List[Dict]:
        """
        Get blockchain blocks
        
        Args:
            limit: Maximum number of blocks to return
            
        Returns:
            List of blocks
        """
        return self.chain[-limit:]
    
    def get_block_by_index(self, index: int) -> Optional[Dict]:
        """
        Get block by index
        
        Args:
            index: Block index
            
        Returns:
            Block or None if not found
        """
        if 0 <= index < len(self.chain):
            return self.chain[index]
        return None
    
    def get_block_by_hash(self, block_hash: str) -> Optional[Dict]:
        """
        Get block by hash
        
        Args:
            block_hash: Block hash
            
        Returns:
            Block or None if not found
        """
        for block in self.chain:
            if block['hash'] == block_hash:
                return block
        return None
    
    def get_events_by_ip(self, ip: str, limit: int = 100) -> List[Dict]:
        """
        Get events related to a specific IP
        
        Args:
            ip: IP address
            limit: Maximum number of events
            
        Returns:
            List of events
        """
        events = []
        events_data = self.redis.client.lrange('audit_events', 0, limit * 5)
        
        for event_data in events_data:
            try:
                event = json.loads(event_data)
                event_str = json.dumps(event).lower()
                if ip.lower() in event_str:
                    events.append(event)
                    if len(events) >= limit:
                        break
            except:
                continue
        
        return events
    
    def get_statistics(self) -> Dict:
        """
        Get blockchain statistics
        
        Returns:
            Statistics dictionary
        """
        # Count events by type
        event_types = defaultdict(int)
        events_data = self.redis.client.lrange('audit_events', 0, 999)
        
        for event_data in events_data:
            try:
                event = json.loads(event_data)
                event_types[event.get('event_type', 'UNKNOWN')] += 1
            except:
                continue
        
        # Get time range
        first_block = self.chain[0] if self.chain else None
        last_block = self.chain[-1] if self.chain else None
        
        first_time = datetime.fromisoformat(first_block['timestamp']) if first_block else None
        last_time = datetime.fromisoformat(last_block['timestamp']) if last_block else None
        
        time_span_days = (last_time - first_time).days if first_time and last_time else 0
        
        # Calculate average events per block
        total_events = sum(event_types.values())
        avg_events_per_block = total_events / len(self.chain) if self.chain else 0
        
        return {
            'total_blocks': len(self.chain),
            'total_events': total_events,
            'events_by_type': dict(event_types),
            'first_block_time': first_block['timestamp'] if first_block else None,
            'last_block_time': last_block['timestamp'] if last_block else None,
            'time_span_days': time_span_days,
            'average_events_per_block': round(avg_events_per_block, 2),
            'pending_events': len(self.pending_events),
            'verification': self.verify_integrity(),
            'block_interval_seconds': self.block_interval
        }
    
    def export_chain(self, format: str = 'json') -> str:
        """
        Export blockchain for audit purposes
        
        Args:
            format: Export format ('json' or 'csv')
            
        Returns:
            Exported data as string
        """
        if format == 'json':
            return json.dumps(self.chain, indent=2)
        
        elif format == 'csv':
            import csv
            import io
            
            output = io.StringIO()
            writer = csv.writer(output)
            
            # Write header
            writer.writerow(['Index', 'Timestamp', 'Event Type', 'Hash', 'Previous Hash', 'Events Count'])
            
            for block in self.chain:
                events_count = len(block.get('data', {}).get('events', []))
                writer.writerow([
                    block['index'],
                    block['timestamp'],
                    block['event_type'],
                    block['hash'][:16] + '...',
                    block['previous_hash'][:16] + '...',
                    events_count
                ])
            
            return output.getvalue()
        
        return json.dumps(self.chain)
    
    def create_audit_report(self, start_time: datetime = None, end_time: datetime = None) -> Dict:
        """
        Create comprehensive audit report
        
        Args:
            start_time: Start time for report
            end_time: End time for report
            
        Returns:
            Audit report dictionary
        """
        if not start_time:
            start_time = datetime.now() - timedelta(days=30)
        if not end_time:
            end_time = datetime.now()
        
        # Get events in time range
        events = self.get_events(start_time=start_time, end_time=end_time, limit=10000)
        
        # Group events by type
        events_by_type = defaultdict(list)
        for event in events:
            events_by_type[event.get('event_type')].append(event)
        
        # Get affected IPs
        affected_ips = set()
        for event in events:
            data = event.get('data', {})
            if 'src_ip' in data:
                affected_ips.add(data['src_ip'])
            if 'dst_ip' in data:
                affected_ips.add(data['dst_ip'])
            if 'ip' in data:
                affected_ips.add(data['ip'])
        
        # Calculate security metrics
        alerts = events_by_type.get('ALERT', [])
        blocks = events_by_type.get('BLOCK_EVENT', [])
        config_changes = events_by_type.get('CONFIG_CHANGE', [])
        
        report = {
            'report_id': f"AUDIT_{start_time.strftime('%Y%m%d')}_{end_time.strftime('%Y%m%d')}",
            'generated_at': datetime.now().isoformat(),
            'time_range': {
                'start': start_time.isoformat(),
                'end': end_time.isoformat(),
                'days': (end_time - start_time).days
            },
            'summary': {
                'total_events': len(events),
                'alerts': len(alerts),
                'block_events': len(blocks),
                'config_changes': len(config_changes),
                'unique_ips_affected': len(affected_ips)
            },
            'events_by_type': {k: len(v) for k, v in events_by_type.items()},
            'top_affected_ips': list(affected_ips)[:20],
            'blockchain_integrity': self.verify_integrity(),
            'statistics': self.get_statistics()
        }
        
        # Add hourly breakdown if there are enough events
        if len(events) > 100:
            hourly_counts = defaultdict(int)
            for event in events:
                hour = datetime.fromisoformat(event['timestamp']).strftime('%Y-%m-%d %H:00')
                hourly_counts[hour] += 1
            
            report['hourly_breakdown'] = dict(sorted(hourly_counts.items()))
        
        # Store report
        self.redis.client.set('audit_latest_report', json.dumps(report))
        self.redis.client.lpush('audit_reports', json.dumps(report))
        self.redis.client.ltrim('audit_reports', 0, 99)
        
        return report
    
    def search_events(self, query: str, limit: int = 100) -> List[Dict]:
        """
        Search events by keyword
        
        Args:
            query: Search query
            limit: Maximum number of events
            
        Returns:
            List of matching events
        """
        events = []
        events_data = self.redis.client.lrange('audit_events', 0, limit * 10)
        
        for event_data in events_data:
            try:
                event = json.loads(event_data)
                event_str = json.dumps(event).lower()
                if query.lower() in event_str:
                    events.append(event)
                    if len(events) >= limit:
                        break
            except:
                continue
        
        return events
    
    def get_event_count_by_type(self) -> Dict:
        """Get count of events by type"""
        event_counts = defaultdict(int)
        events_data = self.redis.client.lrange('audit_events', 0, 9999)
        
        for event_data in events_data:
            try:
                event = json.loads(event_data)
                event_counts[event.get('event_type', 'UNKNOWN')] += 1
            except:
                continue
        
        return dict(event_counts)
    
    def get_chain_health(self) -> Dict:
        """
        Get blockchain health status
        
        Returns:
            Health status dictionary
        """
        verification = self.verify_integrity()
        
        return {
            'integrity_verified': verification['valid'],
            'chain_length': len(self.chain),
            'pending_events': len(self.pending_events),
            'last_block_age_minutes': self._get_last_block_age_minutes(),
            'event_rate_per_hour': self._get_event_rate_per_hour(),
            'storage_usage_mb': self._estimate_storage_usage(),
            'health_status': 'HEALTHY' if verification['valid'] else 'CORRUPTED'
        }
    
    def _get_last_block_age_minutes(self) -> float:
        """Get age of last block in minutes"""
        if not self.chain:
            return 0
        
        last_time = datetime.fromisoformat(self.chain[-1]['timestamp'])
        return (datetime.now() - last_time).total_seconds() / 60
    
    def _get_event_rate_per_hour(self) -> float:
        """Get event rate per hour"""
        events_data = self.redis.client.lrange('audit_events', 0, 999)
        
        if not events_data:
            return 0
        
        # Get oldest and newest events
        try:
            oldest = json.loads(events_data[-1])['timestamp']
            newest = json.loads(events_data[0])['timestamp']
            oldest_time = datetime.fromisoformat(oldest)
            newest_time = datetime.fromisoformat(newest)
            hours = (newest_time - oldest_time).total_seconds() / 3600
            
            if hours > 0:
                return len(events_data) / hours
        except:
            pass
        
        return 0
    
    def _estimate_storage_usage(self) -> float:
        """Estimate storage usage in MB"""
        chain_str = json.dumps(self.chain)
        return len(chain_str) / (1024 * 1024)
    
    def prune_old_blocks(self, max_blocks: int = 1000) -> int:
        """
        Prune old blocks to manage storage
        
        Args:
            max_blocks: Maximum number of blocks to keep
            
        Returns:
            Number of blocks pruned
        """
        if len(self.chain) <= max_blocks:
            return 0
        
        pruned = len(self.chain) - max_blocks
        self.chain = self.chain[-max_blocks:]
        self._save_chain()
        
        return pruned
    
    def get_forensic_data(self, ip: str, hours: int = 24) -> Dict:
        """
        Get forensic data for an IP address
        
        Args:
            ip: IP address to investigate
            hours: Number of hours to look back
            
        Returns:
            Forensic data dictionary
        """
        start_time = datetime.now() - timedelta(hours=hours)
        events = self.get_events(start_time=start_time, limit=1000)
        
        # Filter events by IP
        ip_events = []
        for event in events:
            event_str = json.dumps(event).lower()
            if ip.lower() in event_str:
                ip_events.append(event)
        
        # Analyze patterns
        threat_levels = defaultdict(int)
        actions = defaultdict(int)
        timeline = []
        
        for event in ip_events:
            data = event.get('data', {})
            threat_levels[data.get('threat_level', 'UNKNOWN')] += 1
            actions[data.get('action', event.get('event_type'))] += 1
            
            timeline.append({
                'timestamp': event['timestamp'],
                'event_type': event['event_type'],
                'details': data
            })
        
        # Sort timeline
        timeline.sort(key=lambda x: x['timestamp'])
        
        return {
            'ip': ip,
            'time_range_hours': hours,
            'total_events': len(ip_events),
            'threat_levels': dict(threat_levels),
            'actions': dict(actions),
            'timeline': timeline,
            'blockchain_verified': self.verify_integrity()['valid'],
            'forensic_report_id': f"FORENSIC_{ip}_{int(time.time())}"
        }