import time
import json
import threading
from collections import defaultdict
from datetime import datetime
from kafka import KafkaConsumer, KafkaProducer
import redis
import numpy as np
from app.redis_client import RedisClient

class RedisFeatureExtractorConsumer:
    def __init__(self, kafka_broker='localhost:9092', redis_host='localhost', redis_port=6379):
        """Initialize the Redis-enabled feature consumer"""
        self.consumer = KafkaConsumer(
            'raw-packets',
            bootstrap_servers=kafka_broker,
            auto_offset_reset='latest',
            enable_auto_commit=True,
            group_id='feature-consumer-group',
            value_deserializer=lambda x: json.loads(x.decode('utf-8'))
        )
        
        self.producer = KafkaProducer(
            bootstrap_servers=kafka_broker,
            value_serializer=lambda x: json.dumps(x).encode('utf-8')
        )
        
        # Use your custom RedisClient
        self.redis = RedisClient(host=redis_host, port=redis_port)
        self.flow_buffer = defaultdict(list)
        self.window_seconds = 5
        self.running = True
        self.flow_count = 0
        
        # Test Redis connection
        self.redis.test_connection()
        
        # Start window processor thread
        self.window_thread = threading.Thread(target=self.window_processor)
        self.window_thread.daemon = True
        
    def _convert_timestamp(self, timestamp):
        """Convert timestamp to float, handling various formats"""
        if timestamp is None:
            return time.time()
        
        if isinstance(timestamp, (int, float)):
            return float(timestamp)
        
        if isinstance(timestamp, str):
            try:
                dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
                return dt.timestamp()
            except:
                try:
                    return float(timestamp)
                except:
                    return time.time()
        
        return time.time()
    
    def _convert_to_native(self, value):
        """Convert numpy types to Python native types for JSON serialization"""
        if isinstance(value, (np.int8, np.int16, np.int32, np.int64)):
            return int(value)
        elif isinstance(value, (np.float16, np.float32, np.float64)):
            return float(value)
        elif isinstance(value, np.ndarray):
            return value.tolist()
        elif isinstance(value, dict):
            return {k: self._convert_to_native(v) for k, v in value.items()}
        elif isinstance(value, list):
            return [self._convert_to_native(v) for v in value]
        elif isinstance(value, tuple):
            return tuple(self._convert_to_native(v) for v in value)
        else:
            return value
    
    def process_packet_with_redis(self, packet):
        """Process packet and update flow state in Redis"""
        try:
            src_ip = packet.get('src_ip')
            dst_ip = packet.get('dst_ip')
            src_port = packet.get('src_port', 0)
            dst_port = packet.get('dst_port', 0)
            protocol = packet.get('protocol', 0)
            
            if src_ip is None or dst_ip is None:
                return None
            
            flow_key = (src_ip, dst_ip, src_port, dst_port, protocol)
            flow_key_str = f"{src_ip}:{src_port}-{dst_ip}:{dst_port}-{protocol}"
            
            timestamp = self._convert_timestamp(packet.get('timestamp'))
            packet_copy = packet.copy()
            packet_copy['timestamp'] = timestamp
            
            self.redis.store_flow_state(flow_key_str, packet_copy)
            
            self.flow_buffer[flow_key].append({
                'timestamp': timestamp,
                'packet': packet_copy
            })
            
            return flow_key_str
            
        except Exception as e:
            print(f"❌ Error processing packet: {e}")
            return None
    
    def process_flow(self, flow_key, packets):
        """Extract ALL 12 features from flow and send to Kafka"""
        try:
            # Sort packets by timestamp
            sorted_packets = sorted(packets, key=lambda x: x['timestamp'])
            timestamps = [p['timestamp'] for p in sorted_packets]
            packet_sizes = [p['packet'].get('length', p.get('length', 0)) for p in sorted_packets]
            
            # Get flow metadata
            src_ip, dst_ip, src_port, dst_port, protocol = flow_key
            
            # Calculate duration
            duration = timestamps[-1] - timestamps[0] if len(timestamps) > 1 else 0.001
            
            # Calculate inter-arrival times
            iats = np.diff(timestamps) if len(timestamps) > 1 else [0]
            
            # Calculate statistics
            packet_count = len(packets)
            byte_count = sum(packet_sizes)
            bytes_per_sec = float(byte_count / duration) if duration > 0 else 0.0
            packets_per_sec = float(packet_count / duration) if duration > 0 else 0.0
            avg_packet_size = float(np.mean(packet_sizes)) if packet_sizes else 0.0
            std_packet_size = float(np.std(packet_sizes)) if len(packet_sizes) > 1 else 0.0
            min_packet_size = float(np.min(packet_sizes)) if packet_sizes else 0.0
            max_packet_size = float(np.max(packet_sizes)) if packet_sizes else 0.0
            avg_iat = float(np.mean(iats)) if len(iats) > 0 else 0.0
            std_iat = float(np.std(iats)) if len(iats) > 1 else 0.0
            total_iat = float(np.sum(iats)) if len(iats) > 0 else 0.0
            
            # Collect payloads if applicable (especially relevant for DNS logic down the line)
            payloads = [p['packet'].get('payload', '') for p in sorted_packets if p.get('packet', {}).get('payload')]
            combined_payload = "".join(str(p) for p in payloads)

            # Create features with EXACT names that match the model
            features = {
                # Metadata (not used for ML prediction but kept for context)
                'flow_key': f"{src_ip}:{src_port}-{dst_ip}:{dst_port}-{protocol}",
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'src_port': src_port,
                'dst_port': dst_port,
                'protocol': protocol,
                'payload': combined_payload,
                
                # THE 12 FEATURES THE MODEL EXPECTS - MUST MATCH detector.py
                'flow_duration': float(duration),
                'packet_count': int(packet_count),
                'byte_count': int(byte_count),
                'bytes_per_sec': bytes_per_sec,
                'packets_per_sec': packets_per_sec,
                'avg_packet_size': avg_packet_size,
                'std_packet_size': std_packet_size,
                'min_packet_size': min_packet_size,
                'max_packet_size': max_packet_size,
                'avg_iat': avg_iat,
                'std_iat': std_iat,
                'total_iat': total_iat,
                
                # Timestamp for reference
                'timestamp': float(time.time())
            }
            
            # Convert any remaining numpy types to Python native types
            features = self._convert_to_native(features)
            
            # Verify all 12 features are present
            expected_features = ['flow_duration', 'packet_count', 'byte_count', 'bytes_per_sec',
                                'packets_per_sec', 'avg_packet_size', 'std_packet_size',
                                'min_packet_size', 'max_packet_size', 'avg_iat', 'std_iat', 'total_iat']
            
            missing = [f for f in expected_features if f not in features]
            if missing:
                print(f"⚠️ Warning: Missing features: {missing}")
                return
            
            # Send to Kafka
            self.producer.send('flow-features', features)
            
            # Store in Redis for quick access
            flow_key_str = features['flow_key']
            self.redis.client.setex(f"flow_features:{flow_key_str}", 60, json.dumps(features))
            
            self.flow_count += 1
            print(f"📊 Flow #{self.flow_count}: {src_ip}:{src_port} -> {dst_ip}:{dst_port} "
                  f"({packet_count} pkts, {byte_count} bytes, {duration:.2f}s) [12 features]")
            
        except Exception as e:
            print(f"❌ Error processing flow: {e}")
            import traceback
            traceback.print_exc()
    
    def window_processor(self):
        """Background thread to process windows"""
        while self.running:
            try:
                time.sleep(1)
                self.process_window()
            except Exception as e:
                print(f"❌ Error in window processor: {e}")
    
    def process_window(self):
        """Process flows that have reached their window"""
        current_time = time.time()
        
        for flow_key in list(self.flow_buffer.keys()):
            packets = self.flow_buffer[flow_key]
            if not packets:
                continue
            
            last_packet_time = packets[-1].get('timestamp')
            if isinstance(last_packet_time, str):
                last_packet_time = self._convert_timestamp(last_packet_time)
            
            if current_time - last_packet_time > self.window_seconds:
                self.process_flow(flow_key, packets)
                del self.flow_buffer[flow_key]
    
    def run(self):
        """Main consumer loop"""
        print("\n🔄 Redis-Enabled Feature Consumer started")
        print(f"   Listening to: raw-packets")
        print(f"   Publishing to: flow-features")
        print(f"   Window: {self.window_seconds}s")
        print(f"   Redis: Connected")
        print("-" * 60)
        
        self.window_thread.start()
        
        try:
            for message in self.consumer:
                if not self.running:
                    break
                packet = message.value
                self.process_packet_with_redis(packet)
                
        except KeyboardInterrupt:
            print("\n🛑 Feature consumer stopping...")
        finally:
            self.running = False
            self.consumer.close()
            self.producer.close()
            print(f"\n✅ Feature Consumer stopped. Processed {self.flow_count} flows.")