from kafka import KafkaConsumer, KafkaProducer
import json
from collections import defaultdict
import numpy as np
from datetime import datetime
import threading
import time

class FeatureExtractorConsumer:
    def __init__(self, 
                 bootstrap_servers='localhost:9092',
                 input_topic='raw-packets',
                 output_topic='flow-features',
                 window_seconds=5):
        
        self.consumer = KafkaConsumer(
            input_topic,
            bootstrap_servers=bootstrap_servers,
            value_deserializer=lambda m: json.loads(m.decode('utf-8')),
            group_id='feature-extractor',
            auto_offset_reset='earliest',
            api_version=(0, 10, 2)
        )
        
        self.producer = KafkaProducer(
            bootstrap_servers=bootstrap_servers,
            value_serializer=lambda v: json.dumps(v).encode('utf-8'),
            api_version=(0, 10, 2)
        )
        
        self.input_topic = input_topic
        self.output_topic = output_topic
        self.window_seconds = window_seconds
        self.flows = defaultdict(list)
        self.running = False
        self.flow_count = 0
        
    def extract_features(self, flow_key, packets):
        """Extract ALL 12 features from a flow"""
        is_udp_or_dns = flow_key[2] == 53 or flow_key[3] == 53 or flow_key[4] == 17
        if len(packets) < 2 and not is_udp_or_dns:
            return None
        
        # Sort packets by timestamp
        sorted_packets = sorted(packets, key=lambda x: x['timestamp'])
        timestamps = [p['timestamp'] for p in sorted_packets]
        bytes_array = [p['length'] for p in sorted_packets]
        
        # Calculate inter-arrival times
        iats = np.diff(timestamps) if len(timestamps) > 1 else [0]
        
        # Collect payloads for potential DNS inspection
        payloads = [p.get('payload', '') for p in sorted_packets if p.get('payload')]
        combined_payload = " ".join(str(p) for p in payloads)
        
        # ALL 12 FEATURES the model expects
        features = {
            # Metadata (not used for ML)
            'flow_key': str(flow_key),
            'src_ip': flow_key[0],
            'dst_ip': flow_key[1],
            'src_port': flow_key[2],
            'dst_port': flow_key[3],
            'protocol': flow_key[4],
            'payload': combined_payload,
            
            # 12 NUMERICAL FEATURES for the model - ALL MUST BE PRESENT
            'flow_duration': float(timestamps[-1] - timestamps[0]),
            'packet_count': len(packets),
            'byte_count': int(sum(bytes_array)),
            'bytes_per_sec': float(sum(bytes_array) / max(timestamps[-1] - timestamps[0], 0.001)),
            'packets_per_sec': float(len(packets) / max(timestamps[-1] - timestamps[0], 0.001)),
            'avg_packet_size': float(np.mean(bytes_array)),
            'std_packet_size': float(np.std(bytes_array)) if len(bytes_array) > 1 else 0.0,
            'min_packet_size': float(np.min(bytes_array)),
            'max_packet_size': float(np.max(bytes_array)),
            'avg_iat': float(np.mean(iats)) if len(iats) > 0 else 0.0,
            'std_iat': float(np.std(iats)) if len(iats) > 1 else 0.0,
            'total_iat': float(np.sum(iats)) if len(iats) > 0 else 0.0,
            
            'timestamp': datetime.now().timestamp()
        }
        
        # Verify we have all 12 features
        feature_cols = ['flow_duration', 'packet_count', 'byte_count', 'bytes_per_sec',
                       'packets_per_sec', 'avg_packet_size', 'std_packet_size',
                       'min_packet_size', 'max_packet_size', 'avg_iat', 'std_iat', 'total_iat']
        
        missing = [col for col in feature_cols if col not in features]
        if missing:
            print(f"⚠️ Warning: Missing features: {missing}")
        
        return features
    
    def process_window(self):
        """Process completed flows"""
        current_time = time.time()
        completed_flows = []
        
        for flow_key, packets in list(self.flows.items()):
            last_packet = max(p['timestamp'] for p in packets)
            if current_time - last_packet > self.window_seconds:
                completed_flows.append(flow_key)
        
        for flow_key in completed_flows:
            packets = self.flows.pop(flow_key)
            features = self.extract_features(flow_key, packets)
            
            if features:
                self.flow_count += 1
                # DEBUG: Print feature count
                feature_count = len([k for k in features.keys() if k not in ['flow_key', 'src_ip', 'dst_ip', 'src_port', 'dst_port', 'protocol', 'timestamp']])
                print(f"📊 Flow {self.flow_count}: {flow_key[0]}:{flow_key[2]} -> {flow_key[1]}:{flow_key[3]} ({len(packets)} packets) [{feature_count} features]")
                print(f"🔥 FLOW CREATED: {flow_key}")
                self.producer.send(self.output_topic, value=features)
    
    def run(self):
        """Main consumer loop"""
        self.running = True
        print(f"\n🔄 Feature Consumer started")
        print(f"   Listening to: {self.input_topic}")
        print(f"   Publishing to: {self.output_topic}")
        print(f"   Window: {self.window_seconds}s")
        print("-" * 60)
        
        # Start window processor thread
        def window_processor():
            while self.running:
                self.process_window()
                time.sleep(self.window_seconds)
        
        processor = threading.Thread(target=window_processor, daemon=True)
        processor.start()
        
        # Process incoming packets
        try:
            for message in self.consumer:
                if not self.running:
                    break
                packet = message.value
                flow_key = (
                    packet['src_ip'], packet['dst_ip'],
                    packet['src_port'], packet['dst_port'],
                    packet['protocol']
                )
                self.flows[flow_key].append(packet)
        except KeyboardInterrupt:
            self.stop()
    
    def stop(self):
        """Stop the consumer"""
        self.running = False
        self.consumer.close()
        self.producer.close()
        print(f"\n✅ Feature Consumer stopped. Processed {self.flow_count} flows.")