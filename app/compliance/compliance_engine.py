# app/compliance/compliance_engine.py
"""
Main Compliance Engine - Orchestrates all compliance checks
"""
import json
from datetime import datetime
from typing import Dict, List, Optional
import os

# Import compliance modules
from .critical_assets import CriticalAssetManager
from .pci_dss import PCIDSSCompliance
from .blockchain_audit import BlockchainAudit

# Optional imports for other compliance frameworks (can be added later)
# from .gdpr import GDPRCompliance
# from .hipaa import HIPAACompliance
# from .iso27001 import ISO27001Compliance


class ComplianceEngine:
    """
    Main Compliance Engine
    Orchestrates all compliance audits and reporting
    """
    
    def __init__(self, redis_client):
        """
        Initialize the Compliance Engine
        
        Args:
            redis_client: Redis client instance for data storage
        """
        self.redis = redis_client
        self.asset_manager = None
        self.pci_dss = None
        self.blockchain = None
        self.initialized = False
        
        # Initialize components
        self._initialize_components()
    
    def _initialize_components(self):
        """Initialize all compliance components"""
        try:
            # Initialize Critical Asset Manager
            self.asset_manager = CriticalAssetManager(self.redis)
            print("   ✅ Critical Asset Manager: Ready")
            
            # Initialize PCI-DSS Compliance
            self.pci_dss = PCIDSSCompliance(self.redis, self.asset_manager)
            print("   ✅ PCI-DSS Compliance: Ready")
            
            # Initialize Blockchain Audit
            self.blockchain = BlockchainAudit(self.redis)
            print("   ✅ Blockchain Audit: Ready")
            
            self.initialized = True
            
        except Exception as e:
            print(f"   ⚠️ Compliance component initialization error: {e}")
            self.initialized = False
    
    def audit_all(self) -> Dict:
        """
        Run all compliance audits
        
        Returns:
            Dict containing all audit results
        """
        if not self.initialized:
            return {
                'error': 'Compliance engine not initialized',
                'status': 'ERROR',
                'timestamp': datetime.now().isoformat()
            }
        
        results = {
            'timestamp': datetime.now().isoformat(),
            'overall_status': 'COMPLIANT',
            'frameworks': {}
        }
        
        # Run PCI-DSS audit
        try:
            pci_results = self.pci_dss.audit()
            results['frameworks']['PCI-DSS'] = pci_results
        except Exception as e:
            results['frameworks']['PCI-DSS'] = {
                'status': 'ERROR',
                'error': str(e)
            }
        
        # Calculate overall status
        non_compliant_count = 0
        for framework, result in results['frameworks'].items():
            if isinstance(result, dict) and result.get('status') == 'NON_COMPLIANT':
                non_compliant_count += 1
        
        if non_compliant_count > 0:
            results['overall_status'] = 'PARTIAL_COMPLIANCE'
        
        # If all frameworks have errors, mark as ERROR
        if all(result.get('status') == 'ERROR' for result in results['frameworks'].values()):
            results['overall_status'] = 'ERROR'
        
        return results
    
    def generate_report(self) -> Dict:
        """
        Generate comprehensive compliance report
        
        Returns:
            Dict with full compliance report
        """
        if not self.initialized:
            return {
                'error': 'Compliance engine not initialized',
                'timestamp': datetime.now().isoformat()
            }
        
        audit_results = self.audit_all()
        
        report = {
            'timestamp': datetime.now().isoformat(),
            'report_id': f"COMP-{datetime.now().strftime('%Y%m%d-%H%M%S')}",
            'summary': {
                'overall_status': audit_results['overall_status'],
                'frameworks_checked': list(audit_results['frameworks'].keys()),
                'non_compliant_frameworks': [
                    fw for fw, result in audit_results['frameworks'].items()
                    if result.get('status') == 'NON_COMPLIANT'
                ],
                'total_violations': sum(
                    len(result.get('violations', []))
                    for result in audit_results['frameworks'].values()
                    if isinstance(result, dict)
                )
            },
            'frameworks': audit_results['frameworks'],
            'recommendations': self._generate_recommendations(audit_results),
            'critical_assets': self.asset_manager.get_all_assets() if self.asset_manager else []
        }
        
        # Store report in Redis
        self._store_report(report)
        
        return report
    
    def _generate_recommendations(self, audit_results: Dict) -> List[Dict]:
        """
        Generate remediation recommendations based on audit results
        
        Args:
            audit_results: Results from audit_all()
            
        Returns:
            List of recommendations
        """
        recommendations = []
        
        for framework, result in audit_results.get('frameworks', {}).items():
            if not isinstance(result, dict):
                continue
            
            for violation in result.get('violations', []):
                recommendations.append({
                    'framework': framework,
                    'severity': violation.get('severity', 'MEDIUM'),
                    'title': violation.get('title', 'Compliance Issue'),
                    'description': violation.get('description', ''),
                    'remediation': violation.get('remediation', 'Review compliance requirements'),
                    'risk': violation.get('risk', 'Unknown'),
                    'fine_estimate': violation.get('fine_estimate', 'Varies')
                })
        
        # Sort by severity
        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
        recommendations.sort(key=lambda x: severity_order.get(x['severity'], 4))
        
        return recommendations
    
    def _store_report(self, report: Dict):
        """
        Store compliance report in Redis
        
        Args:
            report: Report data to store
        """
        try:
            # Store latest report
            self.redis.client.set('compliance:latest_report', json.dumps(report))
            
            # Store in historical list
            self.redis.client.lpush('compliance:reports', json.dumps(report))
            self.redis.client.ltrim('compliance:reports', 0, 99)
            
        except Exception as e:
            print(f"⚠️ Failed to store compliance report: {e}")
    
    def get_latest_report(self) -> Optional[Dict]:
        """
        Get the latest compliance report
        
        Returns:
            Latest report or None
        """
        try:
            report_data = self.redis.client.get('compliance:latest_report')
            if report_data:
                return json.loads(report_data)
        except Exception as e:
            print(f"⚠️ Failed to get latest report: {e}")
        
        return None
    
    def get_report_history(self, limit: int = 10) -> List[Dict]:
        """
        Get historical compliance reports
        
        Args:
            limit: Maximum number of reports to return
            
        Returns:
            List of historical reports
        """
        try:
            reports = self.redis.client.lrange('compliance:reports', 0, limit - 1)
            return [json.loads(r) for r in reports] if reports else []
        except Exception as e:
            print(f"⚠️ Failed to get report history: {e}")
            return []
    
    def auto_discover_critical_assets(self) -> Dict:
        """
        Auto-discover critical assets from network traffic
        
        Returns:
            Dict with auto-discovered assets
        """
        if not self.asset_manager:
            return {'error': 'Asset manager not initialized'}
        
        return self.asset_manager.auto_discover()
    
    def get_compliance_summary(self) -> Dict:
        """
        Get quick summary of compliance status
        
        Returns:
            Summary dictionary
        """
        if not self.initialized:
            return {
                'status': 'ERROR',
                'message': 'Compliance engine not initialized'
            }
        
        audit = self.audit_all()
        
        return {
            'status': audit['overall_status'],
            'timestamp': audit['timestamp'],
            'frameworks_status': {
                fw: result.get('status', 'UNKNOWN')
                for fw, result in audit.get('frameworks', {}).items()
            },
            'total_violations': sum(
                len(result.get('violations', []))
                for result in audit.get('frameworks', {}).values()
                if isinstance(result, dict)
            ),
            'blockchain_verified': self.blockchain.verify_integrity().get('valid', False) if self.blockchain else False
        }
    
    def get_statistics(self) -> Dict:
        """
        Get compliance statistics
        
        Returns:
            Statistics dictionary
        """
        summary = self.get_compliance_summary()
        
        # Get blockchain stats
        blockchain_stats = {}
        if self.blockchain:
            blockchain_stats = self.blockchain.get_statistics()
        
        # Get asset stats
        assets = self.asset_manager.get_all_assets() if self.asset_manager else []
        asset_types = {}
        for asset in assets:
            asset_types[asset['type']] = asset_types.get(asset['type'], 0) + 1
        
        return {
            'compliance': summary,
            'blockchain': blockchain_stats,
            'assets': {
                'total': len(assets),
                'by_type': asset_types
            },
            'last_audit': self.redis.client.get('compliance:last_audit') or datetime.now().isoformat()
        }
    
    def record_audit_event(self, event_type: str, data: Dict) -> bool:
        """
        Record an audit event on blockchain
        
        Args:
            event_type: Type of event (e.g., 'alert', 'block', 'configuration_change')
            data: Event data
            
        Returns:
            True if recorded successfully
        """
        if not self.blockchain:
            return False
        
        try:
            self.blockchain.record_event(event_type, data)
            return True
        except Exception as e:
            print(f"⚠️ Failed to record audit event: {e}")
            return False