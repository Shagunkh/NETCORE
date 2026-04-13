# app/__init__.py
import os
import tensorflow as tf

# Configure TensorFlow to use memory growth
gpus = tf.config.experimental.list_physical_devices('GPU')
if gpus:
    try:
        for gpu in gpus:
            tf.config.experimental.set_memory_growth(gpu, True)
        print("✅ TensorFlow GPU memory growth enabled")
    except RuntimeError as e:
        print(f"⚠️ GPU memory growth error: {e}")
else:
    # CPU memory limit
    tf.config.threading.set_inter_op_parallelism_threads(2)
    tf.config.threading.set_intra_op_parallelism_threads(2)
    print("✅ TensorFlow CPU threading limited")

# Disable oneDNN optimizations to save memory
os.environ['TF_ENABLE_ONEDNN_OPTS'] = '0'
os.environ['TF_CPP_MIN_LOG_LEVEL'] = '2'  # Reduce logging