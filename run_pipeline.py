#!/usr/bin/env python
"""
Network IDS Pipeline Runner
Run this to capture traffic and detect anomalies
"""
import sys
import os
from pathlib import Path

# Add app to path
sys.path.append(str(Path(__file__).parent))

from app.packet_capture import PacketCapture
from app.feature_extractor import FeatureExtractor
from app.detector import AnomalyDetector
import pandas as pd
from datetime import datetime
import argparse

def main():
    parser = argparse.ArgumentParser(description='Network IDS Pipeline')
    parser.add_argument('--duration', type=int, default=30,
                       help='Capture duration in seconds')
    parser.add_argument('--interface', type=str, default=None,
                       help='Network interface to capture from')
    parser.add_argument('--packets', type=int, default=100,
                       help='Max packets to capture')
    parser.add_argument('--pcap', type=str, default=None,
                       help='Analyze existing PCAP file instead of capturing')
    
    args = parser.parse_args()
    
    print("="*60)
    print("NETWORK INTRUSION DETECTION SYSTEM")
    print("="*60)
    
    # Initialize components
    capture = PacketCapture(interface=args.interface)
    extractor = FeatureExtractor()
    detector = AnomalyDetector()
    
    # Load or train model
    print("\n[1] Loading detection model...")
    if not detector.load_model():
        print("Training new model...")
        detector.train_model()
        detector.save_model()
    
    # Capture or load packets
    print(f"\n[2] {'Capturing packets' if not args.pcap else 'Loading PCAP'}...")
    if args.pcap:
        # Load from PCAP (simplified - would need proper PCAP reader)
        packets_df = pd.read_csv(args.pcap)  # Assuming CSV for demo
    else:
        packets_df = capture.start_capture(timeout=args.duration)
    
    if len(packets_df) == 0:
        print("No packets captured/existing. Exiting.")
        return
    
    print(f"Captured {len(packets_df)} packets")
    
    # Extract features
    print("\n[3] Extracting flow features...")
    flow_features = extractor.extract_flow_features(packets_df)
    print(f"Extracted {len(flow_features)} flows")
    
    if len(flow_features) == 0:
        print("No complete flows to analyze")
        return
    
    # Detect anomalies
    print("\n[4] Running anomaly detection...")
    results = detector.predict(flow_features)
    
    # Show results
    print("\n[5] RESULTS")
    print("-"*40)
    anomalies = results[results['prediction'] == 1]
    normal = results[results['prediction'] == 0]
    
    print(f"Total Flows: {len(results)}")
    print(f"Normal Traffic: {len(normal)}")
    print(f"ANOMALIES DETECTED: {len(anomalies)}")
    
    if len(anomalies) > 0:
        print("\nSuspicious Flows:")
        for _, row in anomalies.iterrows():
            threat = row['threat_level']
            print(f"  • {row['src_ip']}:{row['src_port']} -> {row['dst_ip']}:{row['dst_port']} "
                  f"[{threat}] Score: {row['anomaly_score']:.3f}")
    
    # Save results
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    output_file = f"output/analysis_{timestamp}.csv"
    results.to_csv(output_file, index=False)
    print(f"\nResults saved to: {output_file}")
    
    # Summary stats
    print("\n" + "="*60)
    print("SUMMARY STATISTICS")
    print(f"Total Traffic: {packets_df['length'].sum()/1024:.2f} KB")
    print(f"Average Packet Size: {packets_df['length'].mean():.1f} bytes")
    print(f"Protocol Distribution:")
    print(f"  • TCP: {len(packets_df[packets_df['protocol']==6])} packets")
    print(f"  • UDP: {len(packets_df[packets_df['protocol']==17])} packets")
    print("="*60)

if __name__ == "__main__":
    main()