# app/deep_detector.py - MODIFIED VERSION
import numpy as np
import pandas as pd
import os
import json
import time
from datetime import datetime
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
import joblib

# Use lazy loading for TensorFlow
from app.tf_loader import tf

class DeepLearningDetector:
    def __init__(self, sequence_length=10, n_features=12):
        self.sequence_length = sequence_length
        self.n_features = n_features
        self.lstm_model = None
        self.cnn_model = None
        self.scaler = StandardScaler()
        self.is_trained = False
        self.model_path = 'models/'
        
        # Create models directory if it doesn't exist
        os.makedirs(self.model_path, exist_ok=True)
    
    def _build_lstm_model(self):
        """Build LSTM model - called only when needed"""
        try:
            from tensorflow.keras.models import Sequential
            from tensorflow.keras.layers import LSTM, Dense, Dropout, Bidirectional
            from tensorflow.keras.optimizers import Adam
            
            model = Sequential([
                Bidirectional(LSTM(64, return_sequences=True), input_shape=(self.sequence_length, self.n_features)),
                Dropout(0.2),
                Bidirectional(LSTM(32)),
                Dropout(0.2),
                Dense(16, activation='relu'),
                Dense(1, activation='sigmoid')
            ])
            
            model.compile(
                optimizer=Adam(learning_rate=0.001),
                loss='binary_crossentropy',
                metrics=['accuracy', tf.keras.metrics.Precision(), tf.keras.metrics.Recall()]
            )
            
            return model
        except Exception as e:
            print(f"⚠️ Could not build LSTM model: {e}")
            return None
    
    def _build_cnn_model(self):
        """Build CNN model - called only when needed"""
        try:
            from tensorflow.keras.models import Sequential
            from tensorflow.keras.layers import Conv1D, MaxPooling1D, Flatten, Dense, Dropout
            from tensorflow.keras.optimizers import Adam
            
            model = Sequential([
                Conv1D(64, kernel_size=3, activation='relu', input_shape=(self.sequence_length, self.n_features)),
                MaxPooling1D(pool_size=2),
                Conv1D(32, kernel_size=3, activation='relu'),
                MaxPooling1D(pool_size=2),
                Flatten(),
                Dense(32, activation='relu'),
                Dropout(0.3),
                Dense(1, activation='sigmoid')
            ])
            
            model.compile(
                optimizer=Adam(learning_rate=0.001),
                loss='binary_crossentropy',
                metrics=['accuracy', tf.keras.metrics.Precision(), tf.keras.metrics.Recall()]
            )
            
            return model
        except Exception as e:
            print(f"⚠️ Could not build CNN model: {e}")
            return None
    
    def create_sequences(self, X, y):
        """Create sequences for LSTM/CNN"""
        X_seq, y_seq = [], []
        for i in range(len(X) - self.sequence_length + 1):
            X_seq.append(X[i:i + self.sequence_length])
            y_seq.append(y[i + self.sequence_length - 1])
        return np.array(X_seq), np.array(y_seq)
    
    def create_synthetic_training_data(self, n_samples=5000):
        """Create synthetic training data"""
        np.random.seed(42)
        
        print(f"📊 Creating deep learning training data with {n_samples} samples...")
        
        n_normal = int(n_samples * 0.8)
        n_anomaly = n_samples - n_normal
        
        normal_data = []
        for i in range(n_normal):
            sample = [
                np.random.uniform(0.1, 5),      # flow_duration
                np.random.poisson(15),           # packet_count
                np.random.poisson(2000),         # byte_count
                np.random.uniform(500, 2000),    # bytes_per_sec
                np.random.uniform(5, 25),        # packets_per_sec
                np.random.uniform(400, 800),     # avg_packet_size
                np.random.uniform(30, 100),      # std_packet_size
                np.random.uniform(60, 200),      # min_packet_size
                np.random.uniform(800, 1500),    # max_packet_size
                np.random.uniform(0.05, 0.3),    # avg_iat
                np.random.uniform(0.02, 0.1),    # std_iat
                np.random.uniform(0.5, 5)        # total_iat
            ]
            normal_data.append(sample)
        
        anomaly_data = []
        for i in range(n_anomaly):
            sample = [
                np.random.uniform(0.5, 10),      # flow_duration
                np.random.poisson(100),           # packet_count
                np.random.poisson(10000),         # byte_count
                np.random.uniform(2000, 5000),    # bytes_per_sec
                np.random.uniform(50, 200),       # packets_per_sec
                np.random.uniform(50, 200),       # avg_packet_size
                np.random.uniform(20, 60),        # std_packet_size
                np.random.uniform(40, 60),        # min_packet_size
                np.random.uniform(100, 300),      # max_packet_size
                np.random.uniform(0.001, 0.05),   # avg_iat
                np.random.uniform(0.001, 0.02),   # std_iat
                np.random.uniform(0.1, 1)         # total_iat
            ]
            anomaly_data.append(sample)
        
        X = np.vstack([normal_data, anomaly_data])
        y = np.hstack([np.zeros(n_normal), np.ones(n_anomaly)])
        
        # Shuffle
        indices = np.random.permutation(len(X))
        X = X[indices]
        y = y[indices]
        
        print(f"   Created {n_normal} normal and {n_anomaly} anomaly samples")
        return X, y
    
    def train(self, X=None, y=None):
        """Train deep learning models"""
        if X is None:
            X, y = self.create_synthetic_training_data(5000)
        
        print("\n🧠 Training Deep Learning Models...")
        print("-" * 50)
        
        # Scale features
        X_scaled = self.scaler.fit_transform(X)
        
        # Create sequences
        X_seq, y_seq = self.create_sequences(X_scaled, y)
        
        if len(X_seq) < 10:
            print("⚠️ Not enough data for training")
            return
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X_seq, y_seq, test_size=0.2, random_state=42
        )
        
        # Train LSTM
        print("🔄 Training Bidirectional LSTM...")
        try:
            self.lstm_model = self._build_lstm_model()
            if self.lstm_model:
                history = self.lstm_model.fit(
                    X_train, y_train,
                    epochs=10,
                    batch_size=32,
                    validation_split=0.2,
                    verbose=1
                )
                # Evaluate
                loss, acc, prec, rec = self.lstm_model.evaluate(X_test, y_test, verbose=0)
                print(f"   ✓ LSTM - Acc: {acc:.3f}, Prec: {prec:.3f}, Rec: {rec:.3f}")
        except Exception as e:
            print(f"   ⚠️ LSTM training failed: {e}")
            self.lstm_model = None
        
        # Train CNN
        print("\n🔄 Training CNN...")
        try:
            self.cnn_model = self._build_cnn_model()
            if self.cnn_model:
                history = self.cnn_model.fit(
                    X_train, y_train,
                    epochs=10,
                    batch_size=32,
                    validation_split=0.2,
                    verbose=1
                )
                # Evaluate
                loss, acc, prec, rec = self.cnn_model.evaluate(X_test, y_test, verbose=0)
                print(f"   ✓ CNN - Acc: {acc:.3f}, Prec: {prec:.3f}, Rec: {rec:.3f}")
        except Exception as e:
            print(f"   ⚠️ CNN training failed: {e}")
            self.cnn_model = None
        
        self.is_trained = True
        print("\n✅ Deep learning models trained successfully!")
    
    def predict(self, df):
        """Predict using deep learning models"""
        if not self.is_trained or (self.lstm_model is None and self.cnn_model is None):
            print("⚠️ Deep learning models not trained")
            return None
        
        # Prepare features
        X = df[self.n_features_names if hasattr(self, 'n_features_names') else df.columns].values
        
        # Scale
        X_scaled = self.scaler.transform(X)
        
        # Create sequence (simple - just duplicate for single sample)
        if len(X_scaled) < self.sequence_length:
            # Pad by duplicating the sample
            X_seq = np.tile(X_scaled, (self.sequence_length, 1)).reshape(1, self.sequence_length, -1)
        else:
            X_seq = X_scaled[-self.sequence_length:].reshape(1, self.sequence_length, -1)
        
        predictions = []
        
        # LSTM prediction
        if self.lstm_model:
            try:
                lstm_pred = self.lstm_model.predict(X_seq, verbose=0)[0][0]
                predictions.append(lstm_pred)
            except:
                pass
        
        # CNN prediction
        if self.cnn_model:
            try:
                cnn_pred = self.cnn_model.predict(X_seq, verbose=0)[0][0]
                predictions.append(cnn_pred)
            except:
                pass
        
        if predictions:
            avg_pred = np.mean(predictions)
            result_df = pd.DataFrame({
                'dl_score': [avg_pred],
                'dl_prediction': [1 if avg_pred > 0.5 else 0]
            })
            return result_df
        
        return None
    
    def save_models(self):
        """Save deep learning models"""
        if self.lstm_model:
            try:
                self.lstm_model.save(os.path.join(self.model_path, 'lstm_model.h5'))
                print("💾 LSTM model saved")
            except Exception as e:
                print(f"⚠️ Failed to save LSTM model: {e}")
        
        if self.cnn_model:
            try:
                self.cnn_model.save(os.path.join(self.model_path, 'cnn_model.h5'))
                print("💾 CNN model saved")
            except Exception as e:
                print(f"⚠️ Failed to save CNN model: {e}")
        
        # Save scaler
        joblib.dump(self.scaler, os.path.join(self.model_path, 'dl_scaler.joblib'))
    
    def load_models(self):
        """Load deep learning models"""
        lstm_path = os.path.join(self.model_path, 'lstm_model.h5')
        cnn_path = os.path.join(self.model_path, 'cnn_model.h5')
        scaler_path = os.path.join(self.model_path, 'dl_scaler.joblib')
        
        loaded = False
        
        if os.path.exists(lstm_path):
            try:
                from tensorflow.keras.models import load_model
                self.lstm_model = load_model(lstm_path)
                print("📂 LSTM model loaded")
                loaded = True
            except Exception as e:
                print(f"⚠️ Failed to load LSTM model: {e}")
        
        if os.path.exists(cnn_path):
            try:
                from tensorflow.keras.models import load_model
                self.cnn_model = load_model(cnn_path)
                print("📂 CNN model loaded")
                loaded = True
            except Exception as e:
                print(f"⚠️ Failed to load CNN model: {e}")
        
        if os.path.exists(scaler_path):
            try:
                self.scaler = joblib.load(scaler_path)
                loaded = True
            except Exception as e:
                print(f"⚠️ Failed to load scaler: {e}")
        
        if loaded:
            self.is_trained = True
        
        return loaded