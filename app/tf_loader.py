# app/tf_loader.py
import os
import sys
import threading

class LazyTensorFlow:
    """Lazy loader for TensorFlow to save memory"""
    _instance = None
    _lock = threading.Lock()
    
    def __new__(cls):
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._loaded = False
        return cls._instance
    
    def _load_tensorflow(self):
        if not self._loaded:
            # Set memory limits before import
            os.environ['TF_ENABLE_ONEDNN_OPTS'] = '0'
            os.environ['TF_CPP_MIN_LOG_LEVEL'] = '2'
            os.environ['TF_FORCE_GPU_ALLOW_GROWTH'] = 'true'
            
            # Import TensorFlow with memory limits
            import tensorflow as tf
            
            # Configure memory growth
            gpus = tf.config.experimental.list_physical_devices('GPU')
            if gpus:
                try:
                    for gpu in gpus:
                        tf.config.experimental.set_memory_growth(gpu, True)
                except RuntimeError:
                    pass
            else:
                # Limit CPU threads
                tf.config.threading.set_inter_op_parallelism_threads(2)
                tf.config.threading.set_intra_op_parallelism_threads(2)
            
            self.tf = tf
            self._loaded = True
        return self.tf
    
    @property
    def keras(self):
        return self._load_tensorflow().keras
    
    @property
    def config(self):
        return self._load_tensorflow().config
    
    @property
    def data(self):
        return self._load_tensorflow().data
    
    def __getattr__(self, name):
        return getattr(self._load_tensorflow(), name)

# Global instance
tf = LazyTensorFlow()