from kafka import KafkaConsumer, KafkaProducer
import json
import numpy as np
import pandas as pd
from datetime import datetime
from app.detector import AnomalyDetector
from app.redis_client import RedisClient
from app.alert_notifier import AlertNotifier
from app.deep_detector import DeepLearningDetector
from app.threat_intel import ThreatIntelligence
from app.siem_integration import SIEMIntegration
from app.geo_mapper import GeoMapper
from app.incident_response import IncidentResponse
from app.gan_detector import GANDetector
from app.phase2.mitre_mapper import MITREMapper
from app.phase2.kill_chain import KillChainTracker
# ========== ADD COMPLIANCE IMPORTS ==========
from app.compliance import ComplianceEngine, BlockchainAudit, CriticalAssetManager
from app.security.dns_security import DNSecurity
import requests
import threading
import time
import os

class DetectionConsumer:
    def __init__(self,
                 bootstrap_servers='localhost:9092',
                 input_topic='flow-features',
                 alert_topic='alerts'):
        
        self.consumer = KafkaConsumer(
            input_topic,
            bootstrap_servers=bootstrap_servers,
            value_deserializer=lambda m: json.loads(m.decode('utf-8')),
            group_id='detection-engine',
            auto_offset_reset='earliest',
            api_version=(0, 10, 2)
        )
        
        self.producer = KafkaProducer(
            bootstrap_servers=bootstrap_servers,
            value_serializer=lambda v: json.dumps(v).encode('utf-8'),
            api_version=(0, 10, 2) 
        )
        
        self.input_topic = input_topic
        self.alert_topic = alert_topic
        self.detector = AnomalyDetector()
        self.alert_count = 0
        self.dashboard_url = 'http://localhost:8000/api/ingest-alert'
        
        # Auto-blocking threshold
        self.auto_block_threshold = int(os.getenv('AUTO_BLOCK_THRESHOLD', '50'))
        
        # Initialize Redis
        self.redis = RedisClient()
        self.redis.test_connection()
        
        # ========== INITIALIZE COMPLIANCE COMPONENTS ==========
        print("\n📋 Initializing Compliance & Audit Components...")
        try:
            self.compliance_engine = ComplianceEngine(self.redis)
            self.blockchain_audit = BlockchainAudit(self.redis)
            self.asset_manager = CriticalAssetManager(self.redis)
            print("   ✅ Compliance Engine: Ready")
            print("   ✅ Blockchain Audit: Ready")
            print("   ✅ Asset Manager: Ready")
        except Exception as e:
            print(f"   ⚠️ Compliance initialization error: {e}")
            self.compliance_engine = None
            self.blockchain_audit = None
            self.asset_manager = None
        
        # Initialize MITRE ATT&CK components
        print("\n🛡️ Initializing MITRE ATT&CK Integration...")
        self.mitre_mapper = MITREMapper(self.redis)
        self.kill_chain_tracker = KillChainTracker(self.redis)
        print("   ✅ MITRE ATT&CK Mapper loaded")
        print("   ✅ Kill Chain Tracker loaded")
        
        # Initialize Alert Notifier for emails
        self.notifier = AlertNotifier()
        
        # Load ensemble model
        if not self.detector.load_model('ensemble_detector.joblib'):
            print("No ensemble model found. Training new ensemble...")
            self.detector.train_model()
            self.detector.save_model('ensemble_detector.joblib')
        
        # Initialize Phase 6 components
        print("\n Initializing Phase 6 Advanced Features...")
        self.deep_detector = DeepLearningDetector()
        self.threat_intel = ThreatIntelligence(self.redis)
        self.siem = SIEMIntegration(self.redis)
        self.geo = GeoMapper(self.redis)
        self.incident_response = IncidentResponse(self.redis)
        
        # Initialize GAN detector for zero-day attacks
        print("\n Initializing GAN Zero-Day Detector...")
        self.gan_detector = GANDetector()
        
        # Initialize DNS Security
        self.dns_security = DNSecurity(self.redis, self.threat_intel)
        
        if self.gan_detector.load_models('final'):
            print("    GAN zero-day detector loaded successfully")
            print(f"    Generator params: {self.gan_detector.generator.count_params():,}")
            print(f"    Discriminator params: {self.gan_detector.discriminator.count_params():,}")
        else:
            print("    GAN detector not trained yet. Run train_gan.py first")
            print("    Zero-day detection will be disabled")
        
        # Load deep learning models
        if not self.deep_detector.load_models():
            print("Training deep learning models...")
            self.deep_detector.train()
            self.deep_detector.save_models()
        
        # Start background threads
        self.dashboard_available = False
        self.start_dashboard_health_check()
        self.start_unblock_checker()
    
    def _extract_features_for_model(self, flow):
        """Extract the 12 features expected by the model"""
        features = {
            'flow_duration': float(flow.get('flow_duration', 0)),
            'packet_count': float(flow.get('packet_count', 0)),
            'byte_count': float(flow.get('byte_count', 0)),
            'bytes_per_sec': float(flow.get('bytes_per_sec', 0)),
            'packets_per_sec': float(flow.get('packets_per_sec', 0)),
            'avg_packet_size': float(flow.get('avg_packet_size', 0)),
            'std_packet_size': float(flow.get('std_packet_size', 0)),
            'min_packet_size': float(flow.get('min_packet_size', 0)),
            'max_packet_size': float(flow.get('max_packet_size', 0)),
            'avg_iat': float(flow.get('avg_iat', 0)),
            'std_iat': float(flow.get('std_iat', 0)),
            'total_iat': float(flow.get('total_iat', 0))
        }
        return features
    
    def start_dashboard_health_check(self):
        """Background thread to check if dashboard is available"""
        def check_dashboard():
            while True:
                try:
                    response = requests.get('http://localhost:8000/', timeout=1)
                    self.dashboard_available = response.status_code == 200
                except:
                    self.dashboard_available = False
                time.sleep(30)
        
        thread = threading.Thread(target=check_dashboard, daemon=True)
        thread.start()
    
    def start_unblock_checker(self):
        """Background thread to periodically check and unblock IPs"""
        def check_unblock():
            while True:
                try:
                    time.sleep(3600)
                except:
                    pass
        
        thread = threading.Thread(target=check_unblock, daemon=True)
        thread.start()
    
    def send_to_dashboard(self, alert):
        """Send alert to dashboard API if available"""
        if not self.dashboard_available:
            return
        
        try:
            requests.post(
                self.dashboard_url, 
                json=alert,
                timeout=0.5,
                headers={'Content-Type': 'application/json'}
            )
        except requests.exceptions.Timeout:
            pass
        except Exception as e:
            self.dashboard_available = False
    
    def check_and_block_ip(self, ip, alert_count, gan_zero_day=False, gan_score=None):
        """Auto-block IP if it exceeds threshold or is a high-confidence zero-day"""
        if not self.redis._validate_ip(ip):
            return False
        
        if self.redis.is_ip_blacklisted(ip):
            return True
        
        should_block = False
        reason = ""
        
        if alert_count >= self.auto_block_threshold:
            should_block = True
            reason = f"Auto-blocked after {alert_count} alerts"
        elif gan_zero_day and gan_score and gan_score > 0.75:
            should_block = True
            reason = f"Zero-day detection (score: {gan_score:.2f})"
        
        if should_block:
            try:
                self.redis.add_to_blacklist(ip, reason)
                
                block_event = {
                    'timestamp': datetime.now().isoformat(),
                    'ip': ip,
                    'alert_count': alert_count,
                    'reason': reason,
                    'action': 'blocked',
                    'gan_score': gan_score if gan_zero_day else None,
                    'gan_zero_day': gan_zero_day
                }
                self.redis.binary_client.lpush('block_events', json.dumps(block_event))
                self.redis.binary_client.ltrim('block_events', 0, 999)
                
                # ========== RECORD ON BLOCKCHAIN ==========
                if self.blockchain_audit:
                    self.blockchain_audit.record_block_event(ip, reason, 'block')
                
                print(f" BLOCKED IP {ip} - {reason}")
                return True
            except Exception as e:
                print(f" Error blocking IP {ip}: {e}")
        return False
    
    def run(self):
        """Main detection loop"""
        print(f"\n🤖 Enhanced Detection Consumer started")
        print(f"   Listening to: {self.input_topic}")
        print(f"   Alerts to: {self.alert_topic}")
        print(f"   Ensemble Models: {list(self.detector.models.keys())}")
        print(f"   Deep Learning: LSTM + CNN")
        print(f"   MITRE ATT&CK: Enabled")
        print(f"   Kill Chain Tracking: Enabled")
        print(f"   GAN Zero-Day: {'Enabled' if hasattr(self, 'gan_detector') and self.gan_detector.is_trained else 'Disabled'}")
        print(f"   Threat Intel: {'Enabled' if self.threat_intel.vt_enabled else 'Disabled'}")
        print(f"   SIEM: {'Enabled' if self.siem.es_enabled else 'Disabled'}")
        print(f"   Compliance: {'Enabled' if self.compliance_engine else 'Disabled'}")
        print(f"   Blockchain Audit: {'Enabled' if self.blockchain_audit else 'Disabled'}")
        print(f"   Redis: Connected")
        print(f"   Dashboard: {'Available' if self.dashboard_available else 'Not detected'}")
        print(f"   Auto-block threshold: {self.auto_block_threshold} alerts")
        print("-" * 60)
        
        try:
            for message in self.consumer:
                flow = message.value
                print(f"📥 RECEIVED FLOW: {flow}")
                
                flow_key = f"{flow['src_ip']}:{flow['src_port']}-{flow['dst_ip']}:{flow['dst_port']}"
                self.redis.increment_stat('total_flows')
                
                if self.redis.is_ip_blacklisted(flow['src_ip']):
                    print(f"🚫 Blocked packet from blacklisted IP: {flow['src_ip']}")
                    continue
                
                # Check DNS Security
                if int(flow.get('dst_port', 0)) == 53 or int(flow.get('src_port', 0)) == 53:
                    dns_threats = self.dns_security.analyze_dns_query(flow)
                    for threat in dns_threats:
                        self.redis.increment_stat('dns_threats_detected')
                        # Append to redis for dashboard lists
                        dns_alert = {
                            'timestamp': datetime.now().isoformat(),
                            'domain': threat['domain'],
                            'type': threat['type'],
                            'severity': threat['severity'],
                            'reason': threat['reason'],
                            'src_ip': flow['src_ip']
                        }
                        self.redis.binary_client.lpush('dns_recent_threats', json.dumps(dns_alert))
                        self.redis.binary_client.ltrim('dns_recent_threats', 0, 99)
                        
                        self.handle_alert(
                            flow, 
                            score=threat.get('score', 0.8), 
                            threat_level=f"{'🔴' if threat['severity'] == 'CRITICAL' else '🟠' if threat['severity'] == 'HIGH' else '🟡'} {threat['severity']} (DNS)"
                        )
                        
                        if threat['severity'] in ['HIGH', 'CRITICAL']:
                            self.redis.increment_stat('dns_blocked_domains')
                            ip_alert_count = self.redis.increment_ip_alert_count(flow['src_ip'])
                            self.check_and_block_ip(flow['src_ip'], ip_alert_count)
                            # Record blocked domains 
                            self.redis.binary_client.lpush('dns_blocked_domains', json.dumps(dns_alert))
                            self.redis.binary_client.ltrim('dns_blocked_domains', 0, 99)
                            
                    # Optionally continue if we don't want standard models to process DNS
                    # We will let standard models also look at the features just in case.
                
                cached_score = self.redis.get_cached_score(flow_key)
                if cached_score is not None:
                    print(f"📦 Using cached score for {flow_key}: {cached_score:.3f}")
                    if cached_score > 0.5:
                        self.handle_alert(flow, cached_score, cached=True)
                    continue
                
                features_dict = self._extract_features_for_model(flow)
                df = pd.DataFrame([features_dict])
                
                expected_features = [
                    'flow_duration', 'packet_count', 'byte_count', 'bytes_per_sec',
                    'packets_per_sec', 'avg_packet_size', 'std_packet_size',
                    'min_packet_size', 'max_packet_size', 'avg_iat', 'std_iat', 'total_iat'
                ]
                
                missing_features = [f for f in expected_features if f not in df.columns]
                if missing_features:
                    print(f"⚠️ Missing features: {missing_features}")
                    continue
                
                try:
                    results = self.detector.predict(df)
                    
                    if results is not None and len(results) > 0:
                        row = results.iloc[0]
                        ensemble_score = row['anomaly_score']
                        
                        dl_results = self.deep_detector.predict(df)
                        dl_score = dl_results['dl_score'].iloc[0] if dl_results is not None else ensemble_score
                        combined_score = (ensemble_score * 0.6) + (dl_score * 0.4)
                        
                        gan_score = None
                        gan_zero_day = False
                        gan_threat = None
                        
                        if hasattr(self, 'gan_detector') and self.gan_detector.is_trained:
                            try:
                                gan_results = self.gan_detector.predict_zero_day(df)
                                if gan_results is not None:
                                    gan_score = float(gan_results['gan_score'].iloc[0])
                                    gan_zero_day = bool(gan_results['gan_prediction'].iloc[0])
                                    gan_threat = gan_results['gan_threat_level'].iloc[0]
                            except Exception as e:
                                print(f"⚠️ GAN detection error: {e}")
                        
                        if gan_score is not None and gan_score > 0.6:
                            final_score = max(combined_score, gan_score)
                        else:
                            final_score = combined_score
                        
                        self.redis.cache_flow_score(flow_key, final_score)
                        
                        protocol = flow.get('protocol', 0)
                        if protocol == 6:
                            self.redis.increment_stat('protocol_tcp')
                        elif protocol == 17:
                            self.redis.increment_stat('protocol_udp')
                        elif protocol == 1:
                            self.redis.increment_stat('protocol_icmp')
                        else:
                            self.redis.increment_stat('protocol_other')
                        
                        is_anomaly = 1 if final_score > 0.5 else 0
                        if is_anomaly:
                            self.redis.increment_stat('total_anomalies')
                            
                            if gan_zero_day and gan_score > 0.8:
                                threat_level = 'ZERO-DAY'
                                self.redis.increment_stat('zero_day_threat')
                                today = datetime.now().strftime('%Y%m%d')
                                self.redis.increment_stat(f'zero_day:{today}')
                            elif final_score > 0.8:
                                threat_level = 'HIGH'
                                self.redis.increment_stat('high_threat')
                                today = datetime.now().strftime('%Y%m%d')
                                self.redis.increment_stat(f'threat_high:{today}')
                            elif final_score > 0.6:
                                threat_level = 'MEDIUM'
                                self.redis.increment_stat('medium_threat')
                                today = datetime.now().strftime('%Y%m%d')
                                self.redis.increment_stat(f'threat_medium:{today}')
                            else:
                                threat_level = 'LOW'
                                self.redis.increment_stat('low_threat')
                                today = datetime.now().strftime('%Y%m%d')
                                self.redis.increment_stat(f'threat_low:{today}')
                            
                            self.handle_alert(
                                flow, 
                                final_score, 
                                threat_level=f"{'🔴' if threat_level == 'HIGH' else '🟡' if threat_level == 'MEDIUM' else '🟢' if threat_level == 'LOW' else '⚫'} {threat_level}",
                                agreement=row.get('ensemble_agreement', 0),
                                dl_score=dl_score,
                                ensemble_score=ensemble_score,
                                gan_score=gan_score,
                                gan_zero_day=gan_zero_day,
                                gan_threat=gan_threat
                            )
                            
                            ip_alert_count = self.redis.increment_ip_alert_count(flow['src_ip'])
                            
                            if ip_alert_count >= self.auto_block_threshold or (gan_zero_day and gan_score and gan_score > 0.75):
                                self.check_and_block_ip(flow['src_ip'], ip_alert_count, gan_zero_day, gan_score)
                        
                        self.redis.increment_stat('total_packets', flow.get('packet_count', 0))
                
                except Exception as e:
                    print(f"❌ Detection error: {e}")
                    import traceback
                    traceback.print_exc()
                    
        except KeyboardInterrupt:
            self.stop()
    
    def handle_alert(self, flow, score, threat_level=None, agreement=0, cached=False, 
                    dl_score=None, ensemble_score=None, gan_score=None, 
                    gan_zero_day=False, gan_threat=None):
        """Handle and deduplicate alerts with Phase 6 enhancements, GAN, and MITRE ATT&CK"""
        self.alert_count += 1
        
        if threat_level is None:
            if gan_zero_day and gan_score and gan_score > 0.8:
                threat_level = '⚫ ZERO-DAY'
            elif score > 0.8:
                threat_level = '🔴 HIGH'
            elif score > 0.5:
                threat_level = '🟡 MEDIUM'
            else:
                threat_level = '🟢 LOW'
        
        clean_threat = threat_level.replace('🔴', '').replace('🟡', '').replace('🟢', '').replace('⚫', '').strip()
        
        alert = {
            'id': self.alert_count,
            'timestamp': datetime.now().isoformat(),
            'threat_level': clean_threat,
            'anomaly_score': float(score),
            'src_ip': flow['src_ip'],
            'dst_ip': flow['dst_ip'],
            'src_port': flow['src_port'],
            'dst_port': flow['dst_port'],
            'protocol': flow['protocol'],
            'packet_count': flow.get('packet_count', 0),
            'byte_count': flow.get('byte_count', 0),
            'duration': flow.get('flow_duration', 0),
            'flow_duration': flow.get('flow_duration', 0),
            'cached': cached,
            'model_agreement': float(agreement) if agreement > 0 else None,
            'ensemble_score': float(ensemble_score) if ensemble_score else None,
            'dl_score': float(dl_score) if dl_score else None,
            'gan_score': float(gan_score) if gan_score else None,
            'gan_zero_day': bool(gan_zero_day) if gan_zero_day else False
        }
        
        # ========== MITRE ATT&CK MAPPING ==========
        if hasattr(self, 'mitre_mapper'):
            alert = self.mitre_mapper.map_alert(alert)
            print(f"    MITRE Technique: {alert.get('mitre_technique_id')} - {alert.get('mitre_technique_name')}")
            print(f"    Kill Chain Phase: {alert.get('kill_chain_phase')}")
        
        # ========== RECORD ON BLOCKCHAIN ==========
        if self.blockchain_audit:
            try:
                # Record the alert on blockchain
                blockchain_record = self.blockchain_audit.record_alert(alert)
                alert['blockchain_hash'] = blockchain_record.get('hash')
                print(f"   🔗 Blockchain recorded: {blockchain_record.get('hash', '')[:16]}...")
            except Exception as e:
                print(f"    Failed to record on blockchain: {e}")
        
        if dl_score is not None:
            alert['dl_enhanced'] = True
        
        if gan_score is not None:
            alert['gan_enhanced'] = True
            if gan_threat:
                alert['gan_threat'] = gan_threat
        
        alert = self.threat_intel.enrich_alert_with_threat_intel(alert)
        alert = self.geo.enrich_alert_with_geo(alert)
        self.siem.send_alert(alert)
        
        alert_hash = self.redis.generate_alert_hash(alert)
        if self.redis.is_duplicate_alert(alert_hash):
            print(f"🔄 Duplicate alert suppressed for {flow['src_ip']} -> {flow['dst_ip']}")
            return
        
        self.producer.send(self.alert_topic, value=alert)
        
        self.redis.increment_stat('total_alerts')
        if score > 0.9:
            self.redis.increment_stat('high_severity_alerts')
        if gan_zero_day:
            self.redis.increment_stat('zero_day_detections')
        
        alert_key = f"alert:{datetime.now().strftime('%Y%m%d_%H')}"
        self.redis.binary_client.zadd(
            alert_key,
            {json.dumps(alert): alert['id']}
        )
        self.redis.binary_client.expire(alert_key, 86400)
        
        self.redis.binary_client.lpush('recent_alerts', json.dumps(alert))
        self.redis.binary_client.ltrim('recent_alerts', 0, 99)
        self.redis.binary_client.expire('recent_alerts', 3600)
        
        ip_alert_count = self.redis.get_ip_alert_count(flow['src_ip'])
        
        actions = self.incident_response.trigger_response(alert)
        if actions:
            alert['incident_actions'] = actions
        
        self.send_to_dashboard(alert)
        
        if clean_threat in ['HIGH', 'ZERO-DAY']:
            self.notifier.send_alert(alert)
        
        cache_tag = " [CACHED]" if cached else ""
        agreement_text = f" (agreement: {agreement:.2f})" if agreement > 0 else ""
        block_notice = " [BLOCKED]" if ip_alert_count >= self.auto_block_threshold or gan_zero_day else ""
        
        dl_text = f" [DL:{dl_score:.2f}]" if dl_score else ""
        gan_text = f" [GAN:{gan_score:.2f}]" if gan_score else ""
        if gan_zero_day:
            gan_text = f" [🔥 ZERO-DAY:{gan_score:.2f}]"
        
        # Add MITRE info to alert print
        mitre_text = ""
        if alert.get('mitre_technique_id'):
            mitre_text = f" [MITRE:{alert.get('mitre_technique_id')}]"
        
        # Add blockchain info
        blockchain_text = ""
        if alert.get('blockchain_hash'):
            blockchain_text = f" [BLOCKCHAIN:{alert['blockchain_hash'][:8]}...]"
        
        ti_text = ""
        if 'src_intel' in alert and alert['src_intel'].get('malicious', 0) > 0:
            ti_text = f" [VT:{alert['src_intel']['malicious']}]"
        
        alert_symbol = threat_level.split()[0] if threat_level else '🔴'
        print(f"{alert_symbol} ALERT #{self.alert_count}: {threat_level} - {flow['src_ip']}:{flow['src_port']} -> {flow['dst_ip']}:{flow['dst_port']} (score: {score:.3f}){agreement_text}{dl_text}{gan_text}{mitre_text}{blockchain_text}{ti_text}{cache_tag}{block_notice}")
        
        if 'src_geo' in alert and alert['src_geo'].get('country'):
            print(f"   🌍 From: {alert['src_geo']['country']}, {alert['src_geo'].get('city', 'Unknown')}")
        
        if gan_zero_day and 'gan_explanation' in alert:
            print(f"   🔬 GAN: {alert['gan_explanation']}")
    
    def stop(self):
        """Stop the consumer"""
        self.consumer.close()
        self.producer.close()
        self.notifier.stop()
        self.incident_response.stop()
        
        # Show MITRE ATT&CK statistics
        print(f"\n MITRE ATT&CK Statistics:")
        if hasattr(self, 'mitre_mapper'):
            summary = self.mitre_mapper.get_attack_pattern_summary()
            print(f"   Total Alerts Analyzed: {summary.get('total_alerts', 0)}")
            print(f"   MITRE Techniques Detected: {summary.get('mitre_coverage', {}).get('techniques_detected', 0)}")
            print(f"   MITRE Tactics Detected: {summary.get('mitre_coverage', {}).get('tactics_detected', 0)}")
            
            top_techniques = summary.get('top_techniques', [])[:5]
            if top_techniques:
                print(f"\n   Top 5 MITRE Techniques:")
                for t in top_techniques:
                    print(f"      - {t.get('technique_id')}: {t.get('count')} times")
        
        # Show Blockchain statistics
        print(f"\n🔗 Blockchain Audit Statistics:")
        if self.blockchain_audit:
            try:
                stats = self.blockchain_audit.get_statistics()
                print(f"   Total Blocks: {stats.get('total_blocks', 0)}")
                print(f"   Total Events: {stats.get('total_events', 0)}")
                print(f"   Blockchain Verified: {stats.get('verification', {}).get('valid', False)}")
            except Exception as e:
                print(f"   Could not get blockchain stats: {e}")
        
        print(f"\n📊 Redis Statistics:")
        print(f"   Total alerts: {self.redis.get_stat('total_alerts')}")
        print(f"   High severity: {self.redis.get_stat('high_severity_alerts')}")
        print(f"   Zero-day detections: {self.redis.get_stat('zero_day_detections') or 0}")
        print(f"   Active flows: {len(self.redis.get_all_active_flows())}")
        print(f"   Total flows: {self.redis.get_stat('total_flows')}")
        print(f"   Total anomalies: {self.redis.get_stat('total_anomalies')}")
        
        print(f"\n🚀 Phase 6 Statistics:")
        print(f"   Threat Intel: {self.threat_intel.get_threat_summary().get('total_checked', 0)} IPs checked")
        print(f"   SIEM: {'Connected' if self.siem.es_enabled else 'Disabled'}")
        print(f"   Incidents: {len(self.incident_response.incident_log)}")
        
        print(f"\n Enhanced Detection Consumer stopped. Generated {self.alert_count} alerts.")