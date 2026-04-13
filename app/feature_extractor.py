import pandas as pd
import numpy as np
from collections import defaultdict
from datetime import datetime

class FeatureExtractor:
    def __init__(self, time_window=5):
        self.time_window = time_window  # seconds
        self.flow_cache = defaultdict(list)
        
    def extract_flow_features(self, packets_df):
        """Extract flow-based features from packets"""
        if len(packets_df) == 0:
            return pd.DataFrame()
            
        # Group by flow (src_ip, dst_ip, src_port, dst_port, protocol)
        flows = {}
        
        for _, packet in packets_df.iterrows():
            # Create flow key
            flow_key = (packet['src_ip'], packet['dst_ip'], 
                       packet['src_port'], packet['dst_port'], 
                       packet['protocol'])
            
            if flow_key not in flows:
                flows[flow_key] = {
                    'packets': [],
                    'bytes': [],
                    'timestamps': [],
                    'src_ip': packet['src_ip'],
                    'dst_ip': packet['dst_ip'],
                    'src_port': packet['src_port'],
                    'dst_port': packet['dst_port'],
                    'protocol': packet['protocol']
                }
            
            flows[flow_key]['packets'].append(1)
            flows[flow_key]['bytes'].append(packet['length'])
            flows[flow_key]['timestamps'].append(packet['timestamp'])
        
        # Calculate features for each flow
        features = []
        for flow_key, flow_data in flows.items():
            timestamps = np.array(flow_data['timestamps'])
            bytes_array = np.array(flow_data['bytes'])
            
            if len(timestamps) < 2:
                continue
                
            # Calculate inter-arrival times
            iats = np.diff(timestamps)
            
            feature_vector = {
                'src_ip': flow_data['src_ip'],
                'dst_ip': flow_data['dst_ip'],
                'src_port': flow_data['src_port'],
                'dst_port': flow_data['dst_port'],
                'protocol': flow_data['protocol'],
                'flow_duration': timestamps[-1] - timestamps[0],
                'packet_count': len(flow_data['packets']),
                'byte_count': np.sum(bytes_array),
                'bytes_per_sec': np.sum(bytes_array) / max(timestamps[-1] - timestamps[0], 0.001),
                'packets_per_sec': len(flow_data['packets']) / max(timestamps[-1] - timestamps[0], 0.001),
                'avg_packet_size': np.mean(bytes_array),
                'std_packet_size': np.std(bytes_array) if len(bytes_array) > 1 else 0,
                'min_packet_size': np.min(bytes_array),
                'max_packet_size': np.max(bytes_array),
                'avg_iat': np.mean(iats) if len(iats) > 0 else 0,
                'std_iat': np.std(iats) if len(iats) > 1 else 0,
                'total_iat': np.sum(iats) if len(iats) > 0 else 0
            }
            features.append(feature_vector)
            
        return pd.DataFrame(features)
    
    def extract_statistical_features(self, packets_df):
        """Extract statistical features from all packets"""
        if len(packets_df) == 0:
            return {}
            
        stats = {
            'total_packets': len(packets_df),
            'total_bytes': packets_df['length'].sum(),
            'unique_src_ips': packets_df['src_ip'].nunique(),
            'unique_dst_ips': packets_df['dst_ip'].nunique(),
            'unique_ports': packets_df['dst_port'].nunique(),
            'packet_rate': len(packets_df) / self.time_window,
            'byte_rate': packets_df['length'].sum() / self.time_window,
            'avg_packet_size': packets_df['length'].mean(),
            'std_packet_size': packets_df['length'].std() if len(packets_df) > 1 else 0,
            'tcp_ratio': (packets_df['protocol'] == 6).sum() / len(packets_df) if len(packets_df) > 0 else 0,
            'udp_ratio': (packets_df['protocol'] == 17).sum() / len(packets_df) if len(packets_df) > 0 else 0
        }
        return stats