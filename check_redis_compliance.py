#!/usr/bin/env python
"""
Check Redis Compliance Data
Verifies compliance violations, blockchain records, and security stats
"""

import redis
import json
from datetime import datetime

def safe_get_value(r, key):
    """Safely get value regardless of type"""
    try:
        # Try as string
        val = r.get(key)
        if val is not None:
            return val
    except:
        pass
    
    try:
        # Try as list length
        length = r.llen(key)
        if length > 0:
            return f"[{length} items]"
    except:
        pass
    
    try:
        # Try as set size
        size = r.scard(key)
        if size > 0:
            return f"{{set with {size} items}}"
    except:
        pass
    
    return None

def check_redis_compliance():
    """Check all compliance-related data in Redis"""
    
    try:
        # Connect to Redis
        r = redis.Redis(
            host='localhost', 
            port=6379, 
            decode_responses=True,
            socket_connect_timeout=5
        )
        
        # Test connection
        r.ping()
        print("✅ Connected to Redis successfully!\n")
        
    except redis.ConnectionError as e:
        print(f"❌ Cannot connect to Redis: {e}")
        print("\nMake sure Redis is running:")
        print("  - Check if Redis service is started")
        print("  - Run: python run_redis_pipeline.py in another terminal")
        return
    except Exception as e:
        print(f"❌ Error: {e}")
        return
    
    print("="*70)
    print("📊 REDIS COMPLIANCE & SECURITY DATA")
    print("="*70)
    
    # 1. Check Compliance Keys
    print("\n⚖️ COMPLIANCE VIOLATIONS")
    print("-" * 50)
    
    compliance_frameworks = ['pci_dss', 'gdpr', 'hipaa', 'iso27001']
    total_violations = 0
    
    for framework in compliance_frameworks:
        count_key = f"compliance:{framework}:count"
        score_key = f"compliance:{framework}:score"
        violations_key = f"compliance:{framework}:violations"
        
        # Try to get count (might be string or int)
        count_raw = r.get(count_key)
        count = int(count_raw) if count_raw and str(count_raw).isdigit() else 0
        
        # Get score
        score_raw = r.get(score_key)
        score = int(score_raw) if score_raw and str(score_raw).isdigit() else 100
        
        # Get violations list length
        violations_count = r.llen(violations_key) if r.exists(violations_key) else 0
        
        if count > 0 or violations_count > 0:
            total_violations += count
            print(f"\n  🔴 {framework.upper()}:")
            print(f"     Violations: {count} (stored: {violations_count} records)")
            print(f"     Score: {score}%")
            
            # Show last violation
            if violations_count > 0:
                last_violation_raw = r.lindex(violations_key, -1)
                if last_violation_raw:
                    try:
                        last_violation = json.loads(last_violation_raw)
                        print(f"     Last: {last_violation.get('description', 'N/A')[:60]}...")
                    except:
                        print(f"     Last: {last_violation_raw[:60]}...")
        else:
            print(f"\n  🟢 {framework.upper()}: No violations recorded")
    
    print(f"\n  📊 TOTAL VIOLATIONS: {total_violations}")
    
    # 2. Overall Compliance Score
    print("\n📈 OVERALL COMPLIANCE")
    print("-" * 50)
    overall_score_raw = r.get("compliance:overall_score")
    if overall_score_raw:
        try:
            overall_score = int(float(overall_score_raw))
            print(f"  Overall Score: {overall_score}%")
            
            # Show score interpretation
            if overall_score >= 90:
                print(f"  Status: ✅ EXCELLENT - Compliant")
            elif overall_score >= 70:
                print(f"  Status: ⚠️ GOOD - Needs improvement")
            elif overall_score >= 50:
                print(f"  Status: 🔴 POOR - Action required")
            else:
                print(f"  Status: 💀 CRITICAL - Immediate action required")
        except:
            print(f"  Overall Score: {overall_score_raw}")
    else:
        print("  No overall compliance score found (default: 100%)")
    
    # 3. Blockchain Audit Trail
    print("\n🔗 BLOCKCHAIN AUDIT TRAIL")
    print("-" * 50)
    
    # Try different blockchain key patterns
    blockchain_keys = ['blockchain:blocks', 'blockchain:chain', 'audit:blockchain']
    total_blocks = 0
    
    for bk in blockchain_keys:
        if r.exists(bk):
            blocks_count = r.llen(bk) if r.type(bk) == 'list' else r.scard(bk)
            if blocks_count > 0:
                total_blocks += blocks_count
                print(f"  {bk}: {blocks_count} blocks")
    
    if total_blocks == 0:
        # Check for any blockchain keys
        all_keys = r.keys('*blockchain*') or r.keys('*audit*')
        if all_keys:
            print(f"  Found blockchain-related keys: {len(all_keys)}")
            for key in all_keys[:5]:
                key_type = r.type(key)
                size = r.llen(key) if key_type == 'list' else r.scard(key) if key_type == 'set' else 1
                print(f"    - {key} ({key_type}, {size} items)")
        else:
            print("  No blockchain records found")
    
    # 4. Critical Assets
    print("\n🏢 CRITICAL ASSETS")
    print("-" * 50)
    
    asset_keys = ['critical_assets', 'assets:critical', 'compliance:assets']
    assets_found = False
    
    for ak in asset_keys:
        if r.exists(ak):
            assets_found = True
            if r.type(ak) == 'set':
                assets = r.smembers(ak)
                print(f"  {ak}: {len(assets)} assets")
                for asset in list(assets)[:5]:
                    print(f"    - {asset}")
            elif r.type(ak) == 'list':
                assets = r.lrange(ak, 0, -1)
                print(f"  {ak}: {len(assets)} assets")
                for asset in assets[:5]:
                    print(f"    - {asset}")
    
    if not assets_found:
        print("  No critical assets defined")
    
    # 5. Security Statistics
    print("\n🛡️ SECURITY STATISTICS")
    print("-" * 50)
    
    stats_keys = {
        'zero_trust_violations': 'Zero-Trust Violations',
        'dlp_blocks': 'DLP Blocks',
        'alerts_total': 'Total Alerts',
        'blocked_packets': 'Blocked Packets',
        'quarantined_devices': 'Quarantined Devices'
    }
    
    stats_found = False
    for key, label in stats_keys.items():
        value = safe_get_value(r, key)
        if value is not None:
            stats_found = True
            print(f"  {label}: {value}")
    
    if not stats_found:
        print("  No security statistics found")
    
    # 6. Blocked IPs
    print("\n🚫 BLOCKED IPS")
    print("-" * 50)
    
    ip_keys = ['blacklisted_ips', 'blocked_ips', 'ips:blacklist']
    ips_found = False
    
    for ik in ip_keys:
        if r.exists(ik):
            ips_found = True
            if r.type(ik) == 'set':
                blocked = r.smembers(ik)
                print(f"  Blocked IPs: {len(blocked)}")
                for ip in list(blocked)[:10]:
                    print(f"    - {ip}")
            elif r.type(ik) == 'list':
                blocked = r.lrange(ik, 0, -1)
                print(f"  Blocked IPs: {len(blocked)}")
                for ip in blocked[:10]:
                    print(f"    - {ip}")
    
    if not ips_found:
        print("  No IPs blocked")
    
    # 7. UEBA Data
    print("\n👤 UEBA USER RISK PROFILES")
    print("-" * 50)
    
    # Find UEBA keys
    ueba_keys = r.keys('ueba:*') or r.keys('*risk*profile*') or r.keys('*user*baseline*')
    if ueba_keys:
        print(f"  UEBA Data Found: {len(ueba_keys)} keys")
        for key in ueba_keys[:5]:
            key_type = r.type(key)
            if key_type == 'string':
                value = r.get(key)
                try:
                    data = json.loads(value)
                    if isinstance(data, dict):
                        score = data.get('current_risk_score', data.get('risk_score', 'N/A'))
                        print(f"    - {key}: Risk Score = {score}")
                    else:
                        print(f"    - {key}: {value[:50]}")
                except:
                    print(f"    - {key}: {value[:50] if value else 'empty'}")
            else:
                size = r.llen(key) if key_type == 'list' else r.scard(key) if key_type == 'set' else 1
                print(f"    - {key}: {key_type} ({size} items)")
    else:
        print("  No UEBA data found")
    
    # 8. All Redis Keys Summary
    print("\n🗂️ ALL REDIS KEYS SUMMARY")
    print("-" * 50)
    
    all_keys = r.keys('*')
    if all_keys:
        # Group by prefix
        key_groups = {}
        for key in all_keys:
            prefix = key.split(':')[0] if ':' in key else key.split('_')[0] if '_' in key else 'other'
            key_groups[prefix] = key_groups.get(prefix, 0) + 1
        
        print(f"  Total Keys: {len(all_keys)}")
        print("  Key Groups:")
        for prefix, count in sorted(key_groups.items())[:15]:
            print(f"    - {prefix}: {count} keys")
        
        # Show sample keys
        print("\n  Sample Keys:")
        for key in list(all_keys)[:10]:
            key_type = r.type(key)
            print(f"    - {key} ({key_type})")
    else:
        print("  No Redis keys found!")
        print("\n  💡 TIP: Make sure your NIDS pipeline is running:")
        print("     python run_redis_pipeline.py --duration 0")
    
    # 9. Recommendations based on findings
    print("\n" + "="*70)
    print("💡 RECOMMENDATIONS")
    print("="*70)
    
    if total_violations == 0:
        print("  ⚠️ No compliance violations detected!")
        print("\n  To trigger compliance violations:")
        print("  1. Make sure your compliance engine is running:")
        print("     python run_redis_pipeline.py --duration 0")
        print("  2. Run the demo to send compliance test packets:")
        print("     python demo_all_features.py")
        print("  3. Check again with this script")
    else:
        print("  ✅ Compliance violations detected!")
        print("\n  Next steps:")
        print("  1. Check dashboard for detailed violations")
        print("  2. Review blockchain audit trail")
        print("  3. Investigate critical assets access")
    
    return True

def watch_live_updates():
    """Watch compliance updates in real-time"""
    try:
        r = redis.Redis(host='localhost', port=6379, decode_responses=True)
        r.ping()
        
        print("\n" + "="*70)
        print("📡 LIVE COMPLIANCE MONITOR (Press Ctrl+C to stop)")
        print("="*70)
        
        last_counts = {}
        
        while True:
            import time
            time.sleep(2)
            
            # Check for changes
            frameworks = ['pci_dss', 'gdpr', 'hipaa', 'iso27001']
            changes = False
            
            for framework in frameworks:
                count_raw = r.get(f"compliance:{framework}:count")
                count = int(count_raw) if count_raw and str(count_raw).isdigit() else 0
                
                if framework not in last_counts:
                    last_counts[framework] = count
                    changes = True
                elif last_counts[framework] != count:
                    changes = True
                    last_counts[framework] = count
            
            if changes:
                print(f"\n🔄 Update at {datetime.now().strftime('%H:%M:%S')}")
                print("-" * 50)
                for framework in frameworks:
                    count_raw = r.get(f"compliance:{framework}:count")
                    count = int(count_raw) if count_raw and str(count_raw).isdigit() else 0
                    
                    score_raw = r.get(f"compliance:{framework}:score")
                    score = int(score_raw) if score_raw and str(score_raw).isdigit() else 100
                    
                    bar = "█" * (int(score) // 10) + "░" * (10 - (int(score) // 10))
                    print(f"  {framework.upper():10} | {bar} | {count} violations | Score: {score}%")
                
                overall_raw = r.get("compliance:overall_score")
                if overall_raw:
                    try:
                        overall = int(float(overall_raw))
                        print(f"  {'OVERALL':10} | Overall Score: {overall}%")
                    except:
                        print(f"  {'OVERALL':10} | Score: {overall_raw}")
    
    except KeyboardInterrupt:
        print("\n\n✅ Stopped monitoring")
    except Exception as e:
        print(f"\n❌ Error: {e}")

if __name__ == "__main__":
    import sys
    
    if len(sys.argv) > 1 and sys.argv[1] == '--watch':
        watch_live_updates()
    else:
        check_redis_compliance()
        
        # Optional: Ask for live monitoring
        try:
            response = input("\n\n🔍 Enable live monitoring? (y/n): ").lower()
            if response == 'y':
                watch_live_updates()
        except KeyboardInterrupt:
            print("\n\n✅ Done")
        except:
            pass