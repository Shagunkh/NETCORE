#!/usr/bin/env python
"""
Run the complete Kafka streaming pipeline
"""
import threading
import time
import argparse
from app.kafka_producer import KafkaPacketProducer
from app.kafka_feature_consumer import FeatureExtractorConsumer
from app.kafka_detection_consumer import DetectionConsumer

def run_producer(duration=30):
    producer = KafkaPacketProducer()
    producer.start_capture(timeout=duration)

def run_feature_consumer():
    consumer = FeatureExtractorConsumer()
    consumer.run()

def run_detection_consumer():
    consumer = DetectionConsumer()
    consumer.run()

def main():
    parser = argparse.ArgumentParser(description='Run Kafka Streaming Pipeline')
    parser.add_argument('--duration', type=int, default=30, help='Capture duration')
    args = parser.parse_args()
    
    print("="*60)
    print("KAFKA STREAMING PIPELINE")
    print("="*60)
    
    # Start consumers in background threads
    print("Starting Feature Consumer...")
    feature_thread = threading.Thread(target=run_feature_consumer, daemon=True)
    feature_thread.start()
    time.sleep(2)
    
    print("Starting Detection Consumer...")
    detection_thread = threading.Thread(target=run_detection_consumer, daemon=True)
    detection_thread.start()
    time.sleep(2)
    
    # Run producer in main thread
    print(f"Starting Packet Producer (capturing for {args.duration}s)...")
    run_producer(duration=args.duration)
    
    print("\nPipeline completed!")
    print("Press Ctrl+C to exit...")
    
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nShutting down...")

if __name__ == "__main__":
    main()