from scapy.all import sniff, IP, TCP, UDP, Raw
from scapy.layers.tls.all import TLS
import pandas as pd
from datetime import datetime
import threading
import time
from .tls_analyzer import TLSAnalyzer

class PacketCapture:
    def __init__(self, interface=None, packet_count=100, redis_client=None):
        self.interface = interface
        self.packet_count = packet_count
        self.packets = []
        self.capture_thread = None
        self.is_capturing = False
        self.redis = redis_client
        self.tls_analyzer = TLSAnalyzer(redis_client) if redis_client else None
        
    def packet_handler(self, pkt):
        """Process each captured packet"""
        if IP in pkt:
            packet_info = {
                'timestamp': datetime.now().timestamp(),
                'src_ip': pkt[IP].src,
                'dst_ip': pkt[IP].dst,
                'protocol': pkt[IP].proto,
                'length': len(pkt),
                'src_port': None,
                'dst_port': None,
                'flags': None
            }
            
            # Add TCP/UDP info
            if TCP in pkt:
                packet_info['src_port'] = pkt[TCP].sport
                packet_info['dst_port'] = pkt[TCP].dport
                packet_info['flags'] = str(pkt[TCP].flags)
                
                # TLS/SSL Handshake Extraction (Port 443)
                if (pkt[TCP].dport == 443 or pkt[TCP].sport == 443) and self.tls_analyzer:
                    try:
                        self.tls_analyzer.analyze_handshake(pkt, pkt[IP].src, pkt[IP].dst)
                    except Exception as e:
                        # Handshake parsing can be complex/noisy, fail silently for now
                        pass
                        
            elif UDP in pkt:
                packet_info['src_port'] = pkt[UDP].sport
                packet_info['dst_port'] = pkt[UDP].dport
                
            self.packets.append(packet_info)
            
    def start_capture(self, timeout=30):
        """Start packet capture"""
        print(f"Starting capture on interface {self.interface} for {timeout} seconds...")
        self.is_capturing = True
        sniff(prn=self.packet_handler, 
              count=self.packet_count,
              timeout=timeout,
              store=False)
        self.is_capturing = False
        print(f"Captured {len(self.packets)} packets")
        return pd.DataFrame(self.packets)
    
    def save_capture(self, df, filename):
        """Save capture to CSV"""
        filepath = f"captures/{filename}"
        df.to_csv(filepath, index=False)
        print(f"Saved to {filepath}")
        return filepath