import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
import joblib
import os
import warnings
warnings.filterwarnings('ignore')

# Try to import XGBoost, but don't fail if not installed
try:
    from xgboost import XGBClassifier
    XGBOOST_AVAILABLE = True
except ImportError:
    XGBOOST_AVAILABLE = False
    print("⚠️ XGBoost not installed. Install with: pip install xgboost")

class EnsemblePredictor:
    """Custom ensemble that handles different model types"""
    def __init__(self, models):
        self.models = models
        
    def predict(self, X):
        """Predict using majority voting"""
        predictions = []
        for name, model in self.models.items():
            if name == 'isolation_forest':
                # Convert Isolation Forest predictions (-1=anomaly, 1=normal) to binary (1=anomaly)
                pred = model.predict(X)
                pred = (pred == -1).astype(int)
            else:
                pred = model.predict(X)
            predictions.append(pred)
        
        # Majority voting
        ensemble_pred = np.mean(predictions, axis=0) > 0.5
        return ensemble_pred.astype(int)
    
    def predict_proba(self, X):
        """Get probability estimates from all models"""
        probas = []
        for name, model in self.models.items():
            if name == 'isolation_forest':
                # Convert Isolation Forest scores to probabilities
                scores = model.score_samples(X)
                # Normalize scores to 0-1 range (higher score = more normal)
                proba = 1 - (scores - scores.min()) / (scores.max() - scores.min() + 1e-10)
                proba = np.clip(proba, 0, 1)
                probas.append(proba)
            elif hasattr(model, 'predict_proba'):
                prob = model.predict_proba(X)
                probas.append(prob[:, 1])  # Probability of anomaly
            else:
                # Fallback to binary predictions
                pred = model.predict(X)
                probas.append(pred.astype(float))
        
        # Average probabilities
        avg_proba = np.mean(probas, axis=0)
        return np.column_stack([1-avg_proba, avg_proba])  # Return [normal_prob, anomaly_prob]

class AnomalyDetector:
    def __init__(self, model_path='models/'):
        self.model_path = model_path
        self.scaler = StandardScaler()
        self.models = {}  # Dictionary to store multiple models
        self.ensemble = None
        self.is_trained = False
        self.feature_cols = [
            'flow_duration', 'packet_count', 'byte_count', 'bytes_per_sec',
            'packets_per_sec', 'avg_packet_size', 'std_packet_size',
            'min_packet_size', 'max_packet_size', 'avg_iat', 'std_iat', 'total_iat'
        ]
        
    def create_synthetic_training_data(self, n_samples=2000):
        """Create enhanced synthetic training data with more realistic patterns"""
        np.random.seed(42)
        
        print(f"📊 Creating synthetic training data with {n_samples} samples...")
        
        # Normal traffic features (80% of data)
        n_normal = int(n_samples * 0.8)
        normal_data = []
        
        # Different types of normal traffic
        for i in range(n_normal):
            # Web browsing pattern
            if i < n_normal * 0.4:
                flow = [
                    np.random.uniform(0.5, 5),     # flow_duration
                    np.random.poisson(15),          # packet_count
                    np.random.poisson(2000),        # byte_count
                    np.random.uniform(500, 2000),   # bytes_per_sec
                    np.random.uniform(5, 25),       # packets_per_sec
                    np.random.uniform(400, 800),    # avg_packet_size
                    np.random.uniform(30, 100),     # std_packet_size
                    np.random.uniform(60, 200),     # min_packet_size
                    np.random.uniform(800, 1500),   # max_packet_size
                    np.random.uniform(0.05, 0.3),   # avg_iat
                    np.random.uniform(0.02, 0.1),   # std_iat
                    np.random.uniform(0.5, 5)       # total_iat
                ]
            # DNS pattern
            elif i < n_normal * 0.7:
                flow = [
                    np.random.uniform(0.1, 1),      # flow_duration
                    np.random.poisson(4),           # packet_count
                    np.random.poisson(500),         # byte_count
                    np.random.uniform(200, 800),    # bytes_per_sec
                    np.random.uniform(2, 8),        # packets_per_sec
                    np.random.uniform(60, 120),     # avg_packet_size
                    np.random.uniform(10, 30),      # std_packet_size
                    np.random.uniform(50, 80),      # min_packet_size
                    np.random.uniform(100, 300),    # max_packet_size
                    np.random.uniform(0.02, 0.1),   # avg_iat
                    np.random.uniform(0.01, 0.05),  # std_iat
                    np.random.uniform(0.1, 0.5)     # total_iat
                ]
            # Video streaming pattern
            else:
                flow = [
                    np.random.uniform(10, 60),      # flow_duration
                    np.random.poisson(100),         # packet_count
                    np.random.poisson(50000),       # byte_count
                    np.random.uniform(1000, 5000),  # bytes_per_sec
                    np.random.uniform(10, 50),      # packets_per_sec
                    np.random.uniform(800, 1400),   # avg_packet_size
                    np.random.uniform(100, 300),    # std_packet_size
                    np.random.uniform(60, 200),     # min_packet_size
                    np.random.uniform(1000, 1500),  # max_packet_size
                    np.random.uniform(0.01, 0.1),   # avg_iat
                    np.random.uniform(0.005, 0.05), # std_iat
                    np.random.uniform(1, 10)        # total_iat
                ]
            normal_data.append(flow)
        
        # Anomalous traffic features (20% of data)
        n_anomaly = n_samples - n_normal
        anomaly_data = []
        
        anomaly_types = [
            'ddos', 'port_scan', 'data_exfiltration', 'dns_tunneling'
        ]
        
        for i in range(n_anomaly):
            anomaly_type = anomaly_types[i % len(anomaly_types)]
            
            if anomaly_type == 'ddos':
                # DDoS attack - many small packets, very fast
                flow = [
                    np.random.uniform(1, 30),       # flow_duration
                    np.random.poisson(500),          # packet_count (very high)
                    np.random.poisson(30000),        # byte_count
                    np.random.uniform(5000, 20000),  # bytes_per_sec (high)
                    np.random.uniform(100, 500),     # packets_per_sec (very high)
                    np.random.uniform(40, 100),      # avg_packet_size (small)
                    np.random.uniform(20, 60),       # std_packet_size
                    np.random.uniform(40, 60),       # min_packet_size
                    np.random.uniform(100, 300),     # max_packet_size
                    np.random.uniform(0.001, 0.01),  # avg_iat (very small)
                    np.random.uniform(0.001, 0.005), # std_iat (very small)
                    np.random.uniform(0.1, 2)        # total_iat
                ]
            elif anomaly_type == 'port_scan':
                # Port scan - many connections, few packets each
                flow = [
                    np.random.uniform(0.5, 5),       # flow_duration
                    np.random.poisson(3),            # packet_count (low per flow)
                    np.random.poisson(300),          # byte_count
                    np.random.uniform(100, 500),     # bytes_per_sec
                    np.random.uniform(1, 5),         # packets_per_sec
                    np.random.uniform(40, 80),       # avg_packet_size
                    np.random.uniform(5, 20),        # std_packet_size
                    np.random.uniform(40, 60),       # min_packet_size
                    np.random.uniform(60, 100),      # max_packet_size
                    np.random.uniform(0.1, 0.5),     # avg_iat
                    np.random.uniform(0.05, 0.2),    # std_iat
                    np.random.uniform(0.2, 2)        # total_iat
                ]
            elif anomaly_type == 'data_exfiltration':
                # Data exfiltration - large packets, unusual pattern
                flow = [
                    np.random.uniform(2, 20),        # flow_duration
                    np.random.poisson(50),           # packet_count
                    np.random.poisson(50000),        # byte_count (very high)
                    np.random.uniform(2000, 10000),  # bytes_per_sec
                    np.random.uniform(5, 30),        # packets_per_sec
                    np.random.uniform(1000, 1400),   # avg_packet_size (large)
                    np.random.uniform(50, 150),      # std_packet_size
                    np.random.uniform(900, 1000),    # min_packet_size (all large)
                    np.random.uniform(1400, 1500),   # max_packet_size
                    np.random.uniform(0.02, 0.2),    # avg_iat
                    np.random.uniform(0.01, 0.1),    # std_iat
                    np.random.uniform(0.5, 5)        # total_iat
                ]
            else:  # dns_tunneling
                # DNS tunneling - many DNS queries, unusual sizes
                flow = [
                    np.random.uniform(1, 10),        # flow_duration
                    np.random.poisson(30),           # packet_count
                    np.random.poisson(5000),         # byte_count
                    np.random.uniform(500, 2000),    # bytes_per_sec
                    np.random.uniform(5, 20),        # packets_per_sec
                    np.random.uniform(200, 400),     # avg_packet_size (larger than normal DNS)
                    np.random.uniform(50, 150),      # std_packet_size
                    np.random.uniform(60, 200),      # min_packet_size
                    np.random.uniform(400, 600),     # max_packet_size
                    np.random.uniform(0.01, 0.1),    # avg_iat
                    np.random.uniform(0.005, 0.05),  # std_iat
                    np.random.uniform(0.1, 1)        # total_iat
                ]
            anomaly_data.append(flow)
            
        X = np.vstack([normal_data, anomaly_data])
        y = np.hstack([np.zeros(len(normal_data)), np.ones(len(anomaly_data))])
        
        # Shuffle the data
        indices = np.random.permutation(len(X))
        X = X[indices]
        y = y[indices]
        
        print(f"   Created {len(normal_data)} normal samples and {len(anomaly_data)} anomaly samples")
        return X, y
    
    def train_model(self, X=None, y=None):
        """Train multiple models and create ensemble"""
        if X is None:
            X, y = self.create_synthetic_training_data(n_samples=2000)
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42
        )
        
        # Scale features
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_test_scaled = self.scaler.transform(X_test)
        
        print("\n🤖 Training multiple models...")
        print("-" * 40)
        
        # 1. Random Forest
        print("🔄 Training Random Forest...")
        rf_model = RandomForestClassifier(
            n_estimators=100,
            max_depth=10,
            random_state=42,
            n_jobs=-1
        )
        rf_model.fit(X_train_scaled, y_train)
        rf_score = rf_model.score(X_test_scaled, y_test)
        print(f"   ✓ Random Forest accuracy: {rf_score:.3f}")
        self.models['random_forest'] = rf_model
        
        # 2. XGBoost (if available)
        if XGBOOST_AVAILABLE:
            print("🔄 Training XGBoost...")
            xgb_model = XGBClassifier(
                n_estimators=100,
                max_depth=6,
                learning_rate=0.1,
                random_state=42,
                use_label_encoder=False,
                eval_metric='logloss'
            )
            xgb_model.fit(X_train_scaled, y_train)
            xgb_score = xgb_model.score(X_test_scaled, y_test)
            print(f"   ✓ XGBoost accuracy: {xgb_score:.3f}")
            self.models['xgboost'] = xgb_model
        
        # 3. Isolation Forest (unsupervised)
        print("🔄 Training Isolation Forest...")
        iforest = IsolationForest(
            contamination=0.2,
            random_state=42,
            n_estimators=100
        )
        iforest.fit(X_train_scaled)
        # Convert Isolation Forest predictions (1 for normal, -1 for anomaly)
        iforest_pred = iforest.predict(X_test_scaled)
        iforest_pred = (iforest_pred == -1).astype(int)
        iforest_score = np.mean(iforest_pred == y_test)
        print(f"   ✓ Isolation Forest accuracy: {iforest_score:.3f}")
        self.models['isolation_forest'] = iforest
        
        # Create custom ensemble
        print("\n🔄 Creating custom ensemble...")
        self.ensemble = EnsemblePredictor(self.models)
        
        # Test ensemble accuracy
        ensemble_pred = self.ensemble.predict(X_test_scaled)
        ensemble_accuracy = np.mean(ensemble_pred == y_test)
        print(f"   ✓ Ensemble accuracy: {ensemble_accuracy:.3f}")
        
        # Also calculate ensemble probability accuracy
        ensemble_proba = self.ensemble.predict_proba(X_test_scaled)
        ensemble_proba_pred = (ensemble_proba[:, 1] > 0.5).astype(int)
        ensemble_proba_accuracy = np.mean(ensemble_proba_pred == y_test)
        print(f"   ✓ Ensemble (probability) accuracy: {ensemble_proba_accuracy:.3f}")
        
        self.is_trained = True
        print("\n✅ Model training complete!")
        return self.models
    
    def predict(self, features_df):
        """Predict using ensemble of models"""
        if not self.is_trained:
            print("Model not trained. Training with default data...")
            self.train_model()
        
        # Check which features are available
        available_cols = [col for col in self.feature_cols if col in features_df.columns]
        
        if len(available_cols) == 0:
            print("No feature columns found for prediction")
            return None
        
        # Prepare features
        X = features_df[available_cols].fillna(0).values
        X_scaled = self.scaler.transform(X)
        
        # Use ensemble for prediction
        if hasattr(self, 'ensemble') and self.ensemble is not None:
            # Get ensemble predictions and probabilities
            final_prediction = self.ensemble.predict(X_scaled)
            ensemble_proba = self.ensemble.predict_proba(X_scaled)
            avg_probability = ensemble_proba[:, 1]  # Probability of anomaly
        else:
            # Fallback to random forest if ensemble not available
            if 'random_forest' in self.models:
                rf_pred = self.models['random_forest'].predict(X_scaled)
                rf_prob = self.models['random_forest'].predict_proba(X_scaled)
                final_prediction = rf_pred
                avg_probability = rf_prob[:, 1]
            else:
                print("No models available for prediction")
                return None
        
        # Get individual model predictions for debugging
        results = features_df.copy()
        results['prediction'] = final_prediction
        results['anomaly_score'] = avg_probability
        
        # Add individual model votes if available
        if len(self.models) > 1:
            for name, model in self.models.items():
                if name == 'isolation_forest':
                    pred = model.predict(X_scaled)
                    results[f'{name}_vote'] = (pred == -1).astype(int)
                else:
                    pred = model.predict(X_scaled)
                    results[f'{name}_vote'] = pred
            
            # Calculate model agreement (lower std = higher agreement)
            vote_cols = [f'{name}_vote' for name in self.models.keys()]
            if vote_cols:
                vote_array = results[vote_cols].values
                results['ensemble_agreement'] = 1 - np.std(vote_array, axis=1)
        
        results['threat_level'] = results['anomaly_score'].apply(
            lambda x: '🔴 HIGH' if x > 0.8 else '🟡 MEDIUM' if x > 0.5 else '🟢 LOW'
        )
        
        return results
    
    def save_model(self, filename='ensemble_detector.joblib'):
        """Save all models and scaler"""
        path = os.path.join(self.model_path, filename)
        save_data = {
            'models': self.models,
            'scaler': self.scaler,
            'is_trained': self.is_trained,
            'feature_cols': self.feature_cols,
            'ensemble': self.ensemble  # Save the ensemble too
        }
        joblib.dump(save_data, path)
        print(f"💾 Ensemble model saved to {path}")
        
    def load_model(self, filename='ensemble_detector.joblib'):
        """Load all models and scaler"""
        path = os.path.join(self.model_path, filename)
        if os.path.exists(path):
            data = joblib.load(path)
            self.models = data['models']
            self.scaler = data['scaler']
            self.is_trained = data['is_trained']
            self.feature_cols = data.get('feature_cols', self.feature_cols)
            self.ensemble = data.get('ensemble', None)  # Load ensemble if exists
            print(f"📂 Ensemble model loaded from {path}")
            print(f"   Models: {list(self.models.keys())}")
            return True
        return False