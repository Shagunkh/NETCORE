from kafka import KafkaProducer
import json
import time
from datetime import datetime
from scapy.all import sniff, IP, TCP, UDP

class KafkaPacketProducer:
    def __init__(self, bootstrap_servers='localhost:9092', topic='raw-packets'):
        self.producer = KafkaProducer(
            bootstrap_servers=bootstrap_servers,
            value_serializer=lambda v: json.dumps(v).encode('utf-8'),
            key_serializer=lambda v: v.encode('utf-8') if v else None,
            api_version=(0, 10, 2)
        )
        self.topic = topic
        self.packet_count = 0
        
    def packet_handler(self, pkt):
        """Process each packet and send to Kafka"""
        if IP in pkt:
            packet_info = {
                'timestamp': datetime.now().timestamp(),
                'src_ip': pkt[IP].src,
                'dst_ip': pkt[IP].dst,
                'protocol': pkt[IP].proto,
                'length': len(pkt),
                'src_port': None,
                'dst_port': None,
                'flags': None,
                'packet_id': self.packet_count,
                'payload': ''
            }
            
            if TCP in pkt:
                packet_info['src_port'] = pkt[TCP].sport
                packet_info['dst_port'] = pkt[TCP].dport
                if pkt[TCP].payload:
                    packet_info['payload'] = str(bytes(pkt[TCP].payload))
            elif UDP in pkt:
                packet_info['src_port'] = pkt[UDP].sport
                packet_info['dst_port'] = pkt[UDP].dport
                # Look specifically for DNS to ensure domain names are properly captured
                if pkt.haslayer('DNS') and pkt.haslayer('DNSQR'):
                    try:
                        dns_qname = pkt['DNSQR'].qname.decode('utf-8', errors='ignore')
                        packet_info['payload'] = f"query {dns_qname}"
                    except:
                        pass
                elif pkt[UDP].payload:
                    packet_info['payload'] = str(bytes(pkt[UDP].payload))
            
            # Create flow key for partitioning
            flow_key = f"{packet_info['src_ip']}-{packet_info['dst_ip']}"
            
            # Send to Kafka
            future = self.producer.send(
                self.topic,
                value=packet_info,
                key=flow_key
            )
            
            try:
                record_metadata = future.get(timeout=10)
                print(f"✓ Packet {self.packet_count}: {packet_info['src_ip']}:{packet_info['src_port']} -> {packet_info['dst_ip']}:{packet_info['dst_port']}")
            except Exception as e:
                print(f"✗ Failed to send packet: {e}")
            
            self.packet_count += 1
            
    def start_capture(self, interface=None, packet_count=100, timeout=30):
        """Start capturing and producing to Kafka"""
        print(f"\n📡 Starting packet capture (timeout: {timeout}s, max packets: {packet_count})...")
        print(f"📨 Sending to Kafka topic: {self.topic}")
        print("-" * 60)
        
        sniff(
            prn=self.packet_handler,
            count=packet_count,
            timeout=timeout,
            store=False
        )
        
        self.producer.flush()
        print("-" * 60)
        print(f"✅ Capture complete. Sent {self.packet_count} packets to Kafka")
        
    def close(self):
        """Close producer"""
        self.producer.close()