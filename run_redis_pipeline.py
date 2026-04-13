#!/usr/bin/env python
"""
Run the complete Kafka + Redis streaming pipeline with Phase 1 Security Features
"""
import os
import sys
import traceback

# Set memory limits BEFORE importing TensorFlow
os.environ['TF_ENABLE_ONEDNN_OPTS'] = '0'
os.environ['TF_CPP_MIN_LOG_LEVEL'] = '2'
os.environ['TF_FORCE_GPU_ALLOW_GROWTH'] = 'true'
os.environ['TF_GPU_ALLOCATOR'] = 'cuda_malloc_async'

# Limit CPU threads
os.environ['OMP_NUM_THREADS'] = '2'
os.environ['OPENBLAS_NUM_THREADS'] = '2'
os.environ['MKL_NUM_THREADS'] = '2'

import threading
import time
import argparse
from app.kafka_producer import KafkaPacketProducer
from app.redis_feature_consumer import RedisFeatureExtractorConsumer
from app.kafka_detection_consumer import DetectionConsumer
from app.redis_client import RedisClient

# Global Phase1 instance for dashboard integration
phase1_instance = None

def run_producer(duration=30):
    producer = KafkaPacketProducer()
    try:
        producer.start_capture(timeout=duration)
    finally:
        producer.close()

def run_feature_consumer():
    consumer = RedisFeatureExtractorConsumer()
    try:
        consumer.run()
    except KeyboardInterrupt:
        consumer.stop()

def run_detection_consumer():
    global phase1_instance
    consumer = DetectionConsumer()
    try:
        # Integrate Phase1 with detection consumer
        if phase1_instance:
            consumer.phase1 = phase1_instance
            print("✅ Phase 1 integrated with Detection Consumer")
        consumer.run()
    except KeyboardInterrupt:
        consumer.stop()

def init_phase1(redis_client):
    """Initialize Phase 1 features with proper error handling"""
    global phase1_instance
    
    print("\n🔐 Initializing Phase 1 Security Features...")
    print("-" * 60)
    
    try:
        # Try to import Phase 1 components
        print("   📦 Importing Phase 1 modules...")
        from app.integration.phase1_integration import Phase1Integration
        
        print("   🚀 Creating Phase1Integration instance...")
        phase1_instance = Phase1Integration(redis_client)
        
        print("   ✅ Zero-Trust Policy Engine: ACTIVE")
        print("   ✅ Micro-Segmentation Manager: ACTIVE")
        print("   ✅ Data Leak Prevention (DLP): ACTIVE")
        print("   ✅ Secure Channel Manager: ACTIVE")
        print("   ✅ Quarantine Manager: ACTIVE")
        
        # Test Phase 1 functionality
        print("\n   🧪 Testing Phase 1 functionality...")
        try:
            test_ip = "192.168.1.100"
            trust_result = phase1_instance.zero_trust.enforce_access(test_ip, "10.180.203.153")
            print(f"   ✅ Trust test passed for {test_ip}: {trust_result['allowed']}")
        except Exception as test_e:
            print(f"   ⚠️ Trust test warning: {test_e}")
        
        # Get initial status
        try:
            status = phase1_instance.get_phase1_status()
            print(f"\n   📊 Zero-Trust Policies: {status['zero_trust']['policies_loaded']}")
            print(f"   🔒 Active Micro-Segments: {status['micro_segmentation']['active_segments']}")
            print(f"   🛡️ DLP Blocks Today: {status['dlp']['total_blocks']}")
        except Exception as status_e:
            print(f"   ⚠️ Could not get status: {status_e}")
        
        print("-" * 60)
        print("✅ Phase 1 Security Features ACTIVE")
        return True
        
    except ImportError as e:
        print(f"   ❌ Import error: {e}")
        print("   Make sure all Phase 1 modules are created:")
        print("     - app/zero_trust/")
        print("     - app/micro_segmentation/")
        print("     - app/dlp/")
        print("     - app/integration/")
        traceback.print_exc()
        return False
        
    except Exception as e:
        print(f"   ❌ Phase 1 initialization error: {e}")
        traceback.print_exc()
        return False

def main():
    global phase1_instance
    
    parser = argparse.ArgumentParser(description='Run Kafka + Redis Streaming Pipeline with Phase 1 Security')
    parser.add_argument('--duration', type=int, default=30, help='Capture duration in seconds')
    parser.add_argument('--packets', type=int, default=100, help='Max packets to capture')
    parser.add_argument('--disable-phase1', action='store_true', help='Disable Phase 1 security features')
    args = parser.parse_args()
    
    print("="*60)
    print("🚀 KAFKA + REDIS STREAMING PIPELINE (with Phase 1 Security)")
    print("="*60)
    print(f"Capture duration: {args.duration}s")
    print(f"Max packets: {args.packets}")
    print("="*60)
    
    # Initialize Redis client
    print("\n📡 Connecting to Redis...")
    redis_client = RedisClient()
    if not redis_client.test_connection():
        print("❌ Redis connection failed. Exiting...")
        sys.exit(1)
    print("✅ Redis connected")
    
    # Initialize Phase 1 Security Features
    phase1_active = False
    if not args.disable_phase1:
        phase1_active = init_phase1(redis_client)
        if not phase1_active:
            print("\n⚠️ Phase 1 features not available. Continuing without Phase 1...")
            phase1_instance = None
    else:
        print("\n⚠️ Phase 1 Security Features DISABLED by user")
        phase1_instance = None
    
    # Start consumers in background threads
    print("\n[1] Starting Redis-Enabled Feature Consumer...")
    feature_thread = threading.Thread(target=run_feature_consumer, daemon=True)
    feature_thread.start()
    time.sleep(2)
    
    print("[2] Starting Enhanced Detection Consumer...")
    if phase1_active:
        print("    🔐 Phase 1 integration enabled")
    detection_thread = threading.Thread(target=run_detection_consumer, daemon=True)
    detection_thread.start()
    time.sleep(2)
    
    # Run producer in main thread
    print(f"[3] Starting Packet Producer...")
    run_producer(duration=args.duration)
    
    print("\n" + "="*60)
    print("✅ Pipeline completed!")
    print("="*60)
    print("\nPress Ctrl+C to exit...")
    
    # Keep running for background services
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n\n👋 Shutting down pipeline...")
        
        # Cleanup Phase 1
        if phase1_instance:
            print("\n📊 Phase 1 Final Statistics:")
            try:
                status = phase1_instance.get_phase1_status()
                print(f"   Total Zero-Trust Violations: {status['zero_trust']['recent_violations']}")
                print(f"   Active Quarantines: {status['micro_segmentation']['quarantined_devices']}")
                print(f"   DLP Events: {status['dlp']['total_blocks']}")
            except Exception as e:
                print(f"   Could not get final stats: {e}")
        
        sys.exit(0)

if __name__ == "__main__":
    main()