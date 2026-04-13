#!/usr/bin/env python
"""
Fake Traffic Generator for Phase 1 Security Features
Simulates malicious traffic while your real pipeline captures real packets
"""
import time
import json
import random
import socket
import threading
import sys
import os
from datetime import datetime

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app.redis_client import RedisClient
from app.integration.phase1_integration import Phase1Integration
from app.kafka_producer import KafkaPacketProducer

class FakeTrafficGenerator:
    def __init__(self):
        self.redis = RedisClient()
        self.phase1 = Phase1Integration(self.redis)
        self.producer = KafkaPacketProducer()
        self.running = True
        self.event_count = 0
        
        # Fake IPs for simulation
        self.fake_ips = {
            'legitimate': ['10.180.203.59', '10.180.203.60', '10.180.203.61', '10.180.203.62', '10.180.203.63'],
            'malicious': ['185.125.190.56', '45.155.205.233', '52.23.111.175', '54.149.25.117', '10.152.57.59'],
            'critical_assets': ['10.180.203.153', '10.202.70.59', '10.152.57.59']
        }
        
        # Malicious payloads
        self.malicious_payloads = [
            ("CREDIT_CARD", "4111-1111-1111-1111", 0.95),
            ("SSN", "123-45-6789", 0.98),
            ("PASSWORD", "password=admin123", 0.92),
            ("API_KEY", "API_KEY=sk_live_abc123def456", 0.94),
            ("AWS_KEY", "AKIAIOSFODNN7EXAMPLE", 0.96),
            ("JWT_TOKEN", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ", 0.89),
            ("SQL_INJECTION", "SELECT * FROM users WHERE username='admin' OR '1'='1'", 0.93),
            ("COMMAND_INJECTION", "; cat /etc/passwd", 0.91),
        ]
        
    def send_fake_packet_to_kafka(self, src_ip, dst_ip, src_port, dst_port, protocol, payload):
        """Send fake packet to Kafka (appears in your pipeline)"""
        packet = {
            'timestamp': datetime.now().isoformat(),
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'src_port': src_port,
            'dst_port': dst_port,
            'protocol': protocol,
            'length': len(payload) + 100,
            'payload': payload,
            'flags': None,
            'packet_id': random.randint(1000, 9999)
        }
        
        try:
            # Send directly to Kafka
            self.producer.producer.send('raw-packets', value=packet)
            return True
        except Exception as e:
            return False
    
    def generate_attack_scenario_1_brute_force(self):
        """Simulate brute force attack from multiple IPs"""
        print("\n🔐 [SCENARIO 1] Brute Force Attack Simulation")
        
        target = random.choice(self.fake_ips['critical_assets'])
        print(f"   Target: {target}")
        
        for attacker in self.fake_ips['malicious'][:3]:
            for attempt in range(5):
                payload = f"POST /login HTTP/1.1\nusername=admin&password=attempt{attempt}"
                self.send_fake_packet_to_kafka(
                    attacker, target,
                    random.randint(10000, 60000), 443,
                    6, payload
                )
                
                # Also process through Phase 1
                result = self.phase1.process_packet_enhanced({
                    'src_ip': attacker,
                    'dst_ip': target,
                    'dst_port': 443,
                    'payload': payload,
                    'size': len(payload)
                })
                
                if not result.get('allowed', True):
                    self.event_count += 1
                    print(f"   🚫 BLOCKED: {attacker} -> {target} (Brute force attempt {attempt+1})")
                
                time.sleep(0.2)
    
    def generate_attack_scenario_2_dlp_exfiltration(self):
        """Simulate data exfiltration with sensitive data"""
        print("\n🛡️ [SCENARIO 2] Data Exfiltration Simulation")
        
        for attacker in self.fake_ips['legitimate'][:2]:
            for payload_type, payload, confidence in self.malicious_payloads[:3]:
                dst = random.choice(self.fake_ips['malicious'])
                
                result = self.phase1.process_packet_enhanced({
                    'src_ip': attacker,
                    'dst_ip': dst,
                    'dst_port': 443,
                    'payload': f"{payload_type}: {payload}",
                    'size': len(payload) * 2
                })
                
                if result.get('dlp', {}).get('blocked', False):
                    self.event_count += 1
                    print(f"   🔴 DLP BLOCKED: {attacker} -> {dst} ({payload_type})")
                else:
                    print(f"   ⚠️ DLP DETECTED: {attacker} -> {dst} ({payload_type})")
                
                time.sleep(0.3)
    
    def generate_attack_scenario_3_lateral_movement(self):
        """Simulate lateral movement between compromised systems"""
        print("\n🔄 [SCENARIO 3] Lateral Movement Simulation")
        
        # First compromise a legitimate machine
        compromised = self.fake_ips['legitimate'][0]
        
        # Then move to other machines
        targets = self.fake_ips['critical_assets'][:2]
        
        for target in targets:
            payload = f"PowerShell -Command Invoke-Command -ComputerName {target} -ScriptBlock {{Get-Process}}"
            
            result = self.phase1.process_packet_enhanced({
                'src_ip': compromised,
                'dst_ip': target,
                'dst_port': 5985,  # WinRM port
                'payload': payload,
                'size': len(payload)
            })
            
            if not result.get('allowed', True):
                self.event_count += 1
                print(f"   🚫 BLOCKED: {compromised} -> {target} (Lateral movement detected)")
            
            time.sleep(0.5)
    
    def generate_attack_scenario_4_command_and_control(self):
        """Simulate C2 beacon traffic"""
        print("\n🎯 [SCENARIO 4] Command & Control Simulation")
        
        for infected in self.fake_ips['legitimate'][:2]:
            c2_server = random.choice(self.fake_ips['malicious'])
            
            # Beacon pattern
            for beacon in range(3):
                payload = f"GET /beacon?id={infected}&data=system_info HTTP/1.1"
                
                result = self.phase1.process_packet_enhanced({
                    'src_ip': infected,
                    'dst_ip': c2_server,
                    'dst_port': 443,
                    'payload': payload,
                    'size': len(payload)
                })
                
                if not result.get('allowed', True):
                    self.event_count += 1
                    print(f"   🚫 BLOCKED: {infected} -> {c2_server} (C2 beacon #{beacon+1})")
                
                time.sleep(0.5)
    
    def generate_attack_scenario_5_privilege_escalation(self):
        """Simulate privilege escalation attempts"""
        print("\n👑 [SCENARIO 5] Privilege Escalation Simulation")
        
        for attacker in self.fake_ips['malicious'][:2]:
            target = self.fake_ips['critical_assets'][0]
            
            payloads = [
                "sudo -u root /bin/bash",
                "CVE-2021-3156 exploit",
                "Dirty Pipe exploit",
                "sudo -E /bin/bash"
            ]
            
            for payload in payloads:
                result = self.phase1.process_packet_enhanced({
                    'src_ip': attacker,
                    'dst_ip': target,
                    'dst_port': 22,
                    'payload': payload,
                    'size': len(payload)
                })
                
                if not result.get('allowed', True):
                    self.event_count += 1
                    print(f"   🚫 BLOCKED: {attacker} -> {target} (Privilege escalation: {payload[:30]})")
                
                time.sleep(0.3)
    
    def generate_attack_scenario_6_dns_tunneling(self):
        """Simulate DNS tunneling for data exfiltration"""
        print("\n📡 [SCENARIO 6] DNS Tunneling Simulation")
        
        for infected in self.fake_ips['legitimate'][:2]:
            dns_server = "8.8.8.8"
            payload = "exfiltrated_data_here.attacker.com"
            
            result = self.phase1.process_packet_enhanced({
                'src_ip': infected,
                'dst_ip': dns_server,
                'dst_port': 53,
                'payload': payload,
                'size': len(payload) * 100  # Large DNS query
            })
            
            # Send to Kafka so the detection consumer sees it
            self.send_fake_packet_to_kafka(
                infected, dns_server,
                random.randint(10000, 60000), 53,
                17, f"query {payload}"
            )
            
            if result.get('dlp', {}).get('blocked', False):
                self.event_count += 1
                print(f"   🚫 BLOCKED: {infected} -> {dns_server} (DNS tunneling detected)")
            
            time.sleep(0.5)
    
    def generate_attack_scenario_7_quarantine(self):
        """Force quarantine of malicious IPs"""
        print("\n🔒 [SCENARIO 7] Quarantine Simulation")
        
        for malicious_ip in self.fake_ips['malicious'][:2]:
            result = self.phase1.quarantine_manager.quarantine_device(
                malicious_ip,
                f"Multiple attack scenarios detected at {datetime.now().strftime('%H:%M:%S')}",
                duration_hours=1
            )
            
            if result:
                self.event_count += 1
                print(f"   🔒 QUARANTINED: {malicious_ip}")
            
            time.sleep(1)
    
    def generate_attack_scenario_8_trust_score_calculation(self):
        """Update trust scores based on behavior"""
        print("\n📊 [SCENARIO 8] Trust Score Calculation")
        
        for ip in self.fake_ips['legitimate'] + self.fake_ips['malicious']:
            # Simulate NIDS anomaly score
            if ip in self.fake_ips['malicious']:
                anomaly_score = random.uniform(0.75, 0.95)
            else:
                anomaly_score = random.uniform(0.05, 0.25)
            
            # Update trust score
            detection_result = {'anomaly_score': anomaly_score}
            self.phase1.integrate_with_existing_detection(
                {'src_ip': ip},
                detection_result
            )
            
            trust_status = self.phase1.trust_scorer.get_trust_status(ip)
            if trust_status:
                print(f"   📈 {ip}: Trust={trust_status.get('score', 0):.2f}, Anomaly={anomaly_score:.2f}")
            
            time.sleep(0.2)
    
    def run_scenarios(self):
        """Run all attack scenarios in a loop"""
        scenarios = [
            self.generate_attack_scenario_1_brute_force,
            self.generate_attack_scenario_2_dlp_exfiltration,
            self.generate_attack_scenario_3_lateral_movement,
            self.generate_attack_scenario_4_command_and_control,
            self.generate_attack_scenario_5_privilege_escalation,
            self.generate_attack_scenario_6_dns_tunneling,
            self.generate_attack_scenario_7_quarantine,
            self.generate_attack_scenario_8_trust_score_calculation
        ]
        
        try:
            cycle = 0
            while self.running:
                cycle += 1
                print("\n" + "="*70)
                print(f"🎯 ATTACK SCENARIO CYCLE #{cycle} - {datetime.now().strftime('%H:%M:%S')}")
                print("="*70)
                
                # Run each scenario
                for scenario in scenarios:
                    if not self.running:
                        break
                    scenario()
                    time.sleep(2)  # Pause between scenarios
                
                # Show stats
                self.print_stats()
                
                # Wait before next cycle
                print("\n⏳ Waiting 30 seconds before next attack cycle...")
                for i in range(30):
                    if not self.running:
                        break
                    time.sleep(1)
                    if i % 5 == 0:
                        print(f"   {30-i} seconds remaining...")
                
        except KeyboardInterrupt:
            print("\n\n🛑 Stopping fake traffic generator...")
        finally:
            self.cleanup()
    
    def print_stats(self):
        """Print current statistics"""
        print(f"\n📊 PHASE 1 STATISTICS:")
        print(f"   Events Generated: {self.event_count}")
        
        try:
            status = self.phase1.get_phase1_status()
            print(f"   Zero-Trust Violations: {status['zero_trust']['recent_violations']}")
            print(f"   DLP Blocks: {status['dlp']['total_blocks']}")
            print(f"   Quarantined Devices: {status['micro_segmentation']['quarantined_devices']}")
            print(f"   Active Trust Scores: {status['trust_scores']['active_count']}")
        except Exception as e:
            print(f"   Stats Error: {e}")
    
    def cleanup(self):
        """Clean up resources"""
        print("\n🧹 Cleaning up...")
        self.producer.close()
        print("✅ Cleanup complete")
        print(f"Total Phase 1 events generated: {self.event_count}")

def main():
    import argparse
    
    parser = argparse.ArgumentParser(description='Fake Traffic Generator for Phase 1 Security Features')
    parser.add_argument('--cycles', type=int, default=0, 
                        help='Number of attack cycles to run (0 = infinite)')
    parser.add_argument('--interval', type=int, default=30,
                        help='Interval between cycles in seconds')
    args = parser.parse_args()
    
    print("="*70)
    print("🎭 FAKE TRAFFIC GENERATOR FOR PHASE 1 SECURITY")
    print("="*70)
    print("This generates simulated malicious traffic to demonstrate Phase 1 features")
    print("Your real pipeline continues capturing real traffic normally")
    print("="*70)
    
    generator = FakeTrafficGenerator()
    
    cycles_run = 0
    try:
        if args.cycles > 0:
            for i in range(args.cycles):
                generator.run_scenarios()
                cycles_run += 1
                if i < args.cycles - 1:
                    print(f"\n⏳ Waiting {args.interval} seconds before next cycle...")
                    time.sleep(args.interval)
        else:
            generator.run_scenarios()
            
    except KeyboardInterrupt:
        print("\n\n👋 Stopping...")
    finally:
        generator.cleanup()
        print(f"\n✅ Completed {cycles_run if args.cycles > 0 else 'multiple'} cycles")

if __name__ == "__main__":
    main()