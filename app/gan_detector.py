"""
GAN-based Zero-Day Attack Detector (AnoGAN Style)
Generative Adversarial Network trained on NORMAL traffic only
to detect anomalies as out-of-distribution samples
"""
import numpy as np
import pandas as pd
import tensorflow as tf
from tensorflow.keras import layers, models, optimizers
from tensorflow.keras.callbacks import EarlyStopping, ModelCheckpoint, TensorBoard
import joblib
import os
import datetime
import matplotlib.pyplot as plt
from sklearn.preprocessing import MinMaxScaler
import warnings
warnings.filterwarnings('ignore')

class GANDetector:
    def __init__(self, model_path='models/'):
        self.model_path = model_path
        self.generator = None
        self.discriminator = None
        self.gan = None
        self.scaler = MinMaxScaler(feature_range=(-1, 1))
        self.is_trained = False
        self.latent_dim = 100  # Dimension of random noise input
        self.feature_cols = [
            'flow_duration', 'packet_count', 'byte_count', 'bytes_per_sec',
            'packets_per_sec', 'avg_packet_size', 'std_packet_size',
            'min_packet_size', 'max_packet_size', 'avg_iat', 'std_iat', 'total_iat'
        ]
        
    def build_generator(self):
        """Creates fake normal traffic samples - BALANCED SIZE"""
        model = models.Sequential([
            # Input: random noise
            layers.Dense(128, input_dim=self.latent_dim),
            layers.LeakyReLU(alpha=0.2),
            layers.BatchNormalization(),
            
            layers.Dense(256),
            layers.LeakyReLU(alpha=0.2),
            layers.BatchNormalization(),
            
            layers.Dense(128),
            layers.LeakyReLU(alpha=0.2),
            layers.BatchNormalization(),
            
            # Output: fake sample (same dimensions as real data)
            layers.Dense(len(self.feature_cols), activation='tanh')
        ])
        
        print(f"✅ Generator built: {model.count_params():,} parameters")
        return model
    
    def build_discriminator(self):
        """Detects real normal traffic vs fake - BALANCED SIZE"""
        model = models.Sequential([
            # Input: traffic sample (real normal or fake)
            layers.Dense(256, input_dim=len(self.feature_cols)),
            layers.LeakyReLU(alpha=0.2),
            layers.Dropout(0.3),
            
            layers.Dense(256),
            layers.LeakyReLU(alpha=0.2),
            layers.Dropout(0.3),
            
            layers.Dense(128),
            layers.LeakyReLU(alpha=0.2),
            layers.Dropout(0.3),
            
            # Output: probability that sample is REAL NORMAL (1) or FAKE (0)
            layers.Dense(1, activation='sigmoid')
        ])
        
        print(f"✅ Discriminator built: {model.count_params():,} parameters")
        return model
    
    def build_gan(self):
        """Combines generator and discriminator"""
        # Freeze discriminator when training generator
        self.discriminator.trainable = False
        
        # GAN = generator -> discriminator
        gan_input = layers.Input(shape=(self.latent_dim,))
        fake_sample = self.generator(gan_input)
        gan_output = self.discriminator(fake_sample)
        
        gan_model = models.Model(gan_input, gan_output)
        
        print(f"✅ GAN built: {gan_model.count_params():,} total parameters")
        return gan_model
    
    def create_training_data(self, n_samples=20000, attack_ratio=0.0):
        """
        Create training data with option to exclude attacks
        For GAN training, we use ONLY normal traffic
        For evaluation, we keep attacks for testing
        """
        np.random.seed(42)
        
        print(f"\n📊 Creating training data with {n_samples} samples...")
        
        # Generate ONLY normal traffic for GAN training
        n_normal = n_samples
        normal_data = []
        
        # Different types of normal traffic patterns
        for i in range(n_normal):
            # Randomly choose normal pattern type
            pattern_type = np.random.choice(['web', 'video', 'dns', 'email'])
            
            if pattern_type == 'web':
                # Web browsing pattern
                flow = [
                    np.random.uniform(0.5, 5),        # flow_duration
                    np.random.poisson(15),             # packet_count
                    np.random.poisson(2000),           # byte_count
                    np.random.uniform(500, 2000),      # bytes_per_sec
                    np.random.uniform(5, 25),          # packets_per_sec
                    np.random.uniform(400, 800),       # avg_packet_size
                    np.random.uniform(30, 100),        # std_packet_size
                    np.random.uniform(60, 200),        # min_packet_size
                    np.random.uniform(800, 1500),      # max_packet_size
                    np.random.uniform(0.05, 0.3),      # avg_iat
                    np.random.uniform(0.02, 0.1),      # std_iat
                    np.random.uniform(0.5, 5)          # total_iat
                ]
            elif pattern_type == 'video':
                # Video streaming
                flow = [
                    np.random.uniform(10, 60),         # flow_duration
                    np.random.poisson(100),            # packet_count
                    np.random.poisson(50000),          # byte_count
                    np.random.uniform(1000, 5000),     # bytes_per_sec
                    np.random.uniform(10, 50),         # packets_per_sec
                    np.random.uniform(800, 1400),      # avg_packet_size
                    np.random.uniform(100, 300),       # std_packet_size
                    np.random.uniform(60, 200),        # min_packet_size
                    np.random.uniform(1000, 1500),     # max_packet_size
                    np.random.uniform(0.01, 0.1),      # avg_iat
                    np.random.uniform(0.005, 0.05),    # std_iat
                    np.random.uniform(1, 10)           # total_iat
                ]
            elif pattern_type == 'dns':
                # DNS traffic
                flow = [
                    np.random.uniform(0.1, 1),         # flow_duration
                    np.random.poisson(4),              # packet_count
                    np.random.poisson(500),            # byte_count
                    np.random.uniform(200, 800),       # bytes_per_sec
                    np.random.uniform(2, 8),           # packets_per_sec
                    np.random.uniform(60, 120),        # avg_packet_size
                    np.random.uniform(10, 30),         # std_packet_size
                    np.random.uniform(50, 80),         # min_packet_size
                    np.random.uniform(100, 300),       # max_packet_size
                    np.random.uniform(0.02, 0.1),      # avg_iat
                    np.random.uniform(0.01, 0.05),     # std_iat
                    np.random.uniform(0.1, 0.5)        # total_iat
                ]
            else:  # email
                flow = [
                    np.random.uniform(1, 10),          # flow_duration
                    np.random.poisson(20),             # packet_count
                    np.random.poisson(10000),          # byte_count
                    np.random.uniform(500, 2000),      # bytes_per_sec
                    np.random.uniform(5, 20),          # packets_per_sec
                    np.random.uniform(400, 800),       # avg_packet_size
                    np.random.uniform(50, 150),        # std_packet_size
                    np.random.uniform(60, 200),        # min_packet_size
                    np.random.uniform(800, 1400),      # max_packet_size
                    np.random.uniform(0.05, 0.2),      # avg_iat
                    np.random.uniform(0.02, 0.1),      # std_iat
                    np.random.uniform(0.5, 5)          # total_iat
                ]
            normal_data.append(flow)
        
        # Create attack data for evaluation only
        attack_data = []
        if attack_ratio > 0:
            n_attacks = int(n_samples * attack_ratio)
            attack_types = ['ddos', 'port_scan', 'data_exfiltration', 'dns_tunneling']
            
            for i in range(n_attacks):
                attack_type = attack_types[i % len(attack_types)]
                
                if attack_type == 'ddos':
                    flow = [
                        np.random.uniform(1, 30),       # flow_duration
                        np.random.poisson(500),          # packet_count
                        np.random.poisson(30000),        # byte_count
                        np.random.uniform(5000, 20000),  # bytes_per_sec
                        np.random.uniform(100, 500),     # packets_per_sec
                        np.random.uniform(40, 100),      # avg_packet_size
                        np.random.uniform(20, 60),       # std_packet_size
                        np.random.uniform(40, 60),       # min_packet_size
                        np.random.uniform(100, 300),     # max_packet_size
                        np.random.uniform(0.001, 0.01),  # avg_iat
                        np.random.uniform(0.001, 0.005), # std_iat
                        np.random.uniform(0.1, 2)        # total_iat
                    ]
                elif attack_type == 'port_scan':
                    flow = [
                        np.random.uniform(0.5, 5),       # flow_duration
                        np.random.poisson(3),            # packet_count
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
                else:  # data exfiltration / dns tunneling
                    flow = [
                        np.random.uniform(2, 20),        # flow_duration
                        np.random.poisson(50),           # packet_count
                        np.random.poisson(5000),         # byte_count
                        np.random.uniform(500, 5000),    # bytes_per_sec
                        np.random.uniform(5, 30),        # packets_per_sec
                        np.random.uniform(100, 600),     # avg_packet_size
                        np.random.uniform(30, 150),      # std_packet_size
                        np.random.uniform(40, 200),      # min_packet_size
                        np.random.uniform(200, 1400),    # max_packet_size
                        np.random.uniform(0.01, 0.2),    # avg_iat
                        np.random.uniform(0.005, 0.1),   # std_iat
                        np.random.uniform(0.1, 5)        # total_iat
                    ]
                attack_data.append(flow)
        
        # Combine normal and attack (if any)
        X = np.vstack([normal_data] + ([attack_data] if attack_data else []))
        
        # Scale to [-1, 1] for tanh output
        X_scaled = self.scaler.fit_transform(X)
        
        # Create labels: 1 for normal, 0 for attack (for evaluation only)
        y = np.hstack([np.ones(n_normal), np.zeros(len(attack_data))]) if attack_data else np.ones(n_normal)
        
        print(f"   Created: {n_normal} normal samples")
        if attack_data:
            print(f"           {len(attack_data)} attack samples (for evaluation)")
        print(f"   Feature range after scaling: [{X_scaled.min():.2f}, {X_scaled.max():.2f}]")
        
        return X_scaled, y, X
    
    def train(self, X=None, y=None, epochs=1000, batch_size=128, save_interval=100):
        """Train the GAN on NORMAL traffic only with improved stability"""
        print("\n" + "="*60)
        print("🧠 TRAINING GAN FOR ZERO-DAY DETECTION (AnoGAN Style)")
        print("="*60)
        print("   Training on NORMAL traffic only")
        print("   Attacks will be detected as anomalies")
        print("="*60)
        
        if X is None:
            X, y, X_orig = self.create_training_data(20000, attack_ratio=0.0)
        
        # Use ONLY normal samples for training
        normal_indices = np.where(y == 1)[0]
        X_normal = X[normal_indices]
        
        print(f"   Training on {len(X_normal)} normal samples")
        
        # Build models
        self.generator = self.build_generator()
        self.discriminator = self.build_discriminator()
        
        # Compile discriminator
        self.discriminator.compile(
            optimizer=optimizers.Adam(learning_rate=0.0003, beta_1=0.5),
            loss='binary_crossentropy',
            metrics=['accuracy']
        )
        
        # Build and compile GAN
        self.gan = self.build_gan()
        self.gan.compile(
            optimizer=optimizers.Adam(learning_rate=0.00005, beta_1=0.5),
            loss='binary_crossentropy'
        )
        
        # Training history
        d_losses = []
        g_losses = []
        d_accs = []
        
        print("\n🚀 Starting GAN Training...")
        print("-" * 60)
        
        half_batch = batch_size // 2
        
        for epoch in range(epochs):
            # --- Train Discriminator (2 steps for stability) ---
            # Select random samples from NORMAL traffic only
            idx = np.random.randint(0, X_normal.shape[0], half_batch)
            real_samples = X_normal[idx]
            
            # Real samples label = 1 (real normal traffic)
            real_labels = np.ones((half_batch, 1))
            
            # Generate fake samples
            noise = np.random.normal(0, 1, (half_batch, self.latent_dim))
            fake_samples = self.generator.predict(noise, verbose=0)
            
            # Fake samples label = 0
            fake_labels = np.zeros((half_batch, 1))
            
            # Train discriminator TWICE for stability
            for _ in range(2):
                d_loss_real = self.discriminator.train_on_batch(real_samples, real_labels)
                d_loss_fake = self.discriminator.train_on_batch(fake_samples, fake_labels)
            
            # --- Train Generator ---
            noise = np.random.normal(0, 1, (batch_size, self.latent_dim))
            misleading_labels = np.ones((batch_size, 1))  # Want discriminator to think fakes are real
            
            g_loss = self.gan.train_on_batch(noise, misleading_labels)
            
            # Extract values
            d_loss_real_val = d_loss_real[0]
            d_acc_real_val = d_loss_real[1]
            
            d_loss_fake_val = d_loss_fake[0]
            d_acc_fake_val = d_loss_fake[1]
            
            d_loss_value = 0.5 * (d_loss_real_val + d_loss_fake_val)
            d_acc_value = 0.5 * (d_acc_real_val + d_acc_fake_val) * 100
            
            d_losses.append(d_loss_value)
            d_accs.append(d_acc_value)

            # Safely extract generator loss
            if isinstance(g_loss, (list, tuple)):
                g_loss_value = float(g_loss[0])
            elif isinstance(g_loss, np.ndarray):
                g_loss_value = float(g_loss.item() if g_loss.size == 1 else g_loss[0])
            else:
                g_loss_value = float(g_loss)
            
            g_losses.append(g_loss_value)
            
            # Print progress
            if epoch % 100 == 0:
                print(f"\nEpoch {epoch:5d}/{epochs}")
                print(f"   D Loss: {d_loss_value:.4f} | D Acc: {d_acc_value:.2f}%")
                print(f"   G Loss: {g_loss_value:.4f}")
            
            # Save models
            if epoch % save_interval == 0 and epoch > 0:
                self.save_models(f"gan_epoch_{epoch}")
        
        print("\n" + "="*60)
        print("✅ GAN Training Complete!")
        print(f"   Final D Loss: {d_losses[-1]:.4f}")
        print(f"   Final D Acc: {d_accs[-1]:.2f}%")
        print(f"   Final G Loss: {g_losses[-1]:.4f}")
        print("="*60)
        
        self.is_trained = True
        self.plot_training_history(d_losses, g_losses, d_accs)
        
        return {
            'd_losses': d_losses,
            'g_losses': g_losses,
            'd_accs': d_accs
        }
    
    def plot_training_history(self, d_losses, g_losses, d_accs):
        """Plot GAN training progress"""
        try:
            plt.figure(figsize=(15, 5))
            
            plt.subplot(1, 3, 1)
            plt.plot(d_losses, label='Discriminator Loss', color='red')
            plt.plot(g_losses, label='Generator Loss', color='blue')
            plt.xlabel('Epoch')
            plt.ylabel('Loss')
            plt.title('GAN Losses')
            plt.legend()
            plt.grid(True, alpha=0.3)
            
            plt.subplot(1, 3, 2)
            plt.plot(d_accs, label='Discriminator Accuracy', color='green')
            plt.xlabel('Epoch')
            plt.ylabel('Accuracy (%)')
            plt.title('Discriminator Accuracy')
            plt.legend()
            plt.grid(True, alpha=0.3)
            
            plt.subplot(1, 3, 3)
            # Show sample generated normal traffic
            noise = np.random.normal(0, 1, (100, self.latent_dim))
            generated = self.generator.predict(noise, verbose=0)
            
            # Plot first 2 features
            plt.scatter(generated[:, 0], generated[:, 1], alpha=0.5, label='Generated', color='orange')
            plt.xlabel(self.feature_cols[0])
            plt.ylabel(self.feature_cols[1])
            plt.title('Generated Normal Traffic Samples')
            plt.legend()
            plt.grid(True, alpha=0.3)
            
            plt.tight_layout()
            
            plot_path = os.path.join(self.model_path, 'gan_training_history.png')
            plt.savefig(plot_path)
            print(f"📊 Training plot saved to {plot_path}")
            
        except Exception as e:
            print(f"⚠️ Could not plot training history: {e}")
    
    def predict_zero_day(self, features_df):
        """
        Predict if a flow is a zero-day attack
        AnoGAN approach: discriminator score indicates normality
        Lower score = more anomalous
        """
        if not self.is_trained:
            print("❌ GAN not trained yet!")
            return None
        
        # Prepare features
        available_cols = [col for col in self.feature_cols if col in features_df.columns]
        X = features_df[available_cols].fillna(0).values
        
        # Scale using same scaler
        X_scaled = self.scaler.transform(X)
        
        # Get discriminator's verdict (how NORMAL it thinks this is)
        # Higher score = more normal, Lower score = more anomalous
        normality_scores = self.discriminator.predict(X_scaled, verbose=0)
        
        # Convert to anomaly score (1 - normality)
        anomaly_scores = 1 - normality_scores.flatten()
        
        # Determine if zero-day (anomaly score > threshold)
        threshold = 0.7  # Can be adjusted based on validation
        
        results = features_df.copy()
        results['gan_score'] = anomaly_scores
        results['gan_prediction'] = (anomaly_scores > threshold).astype(int)
        results['gan_threat_level'] = [
            '🔴 ZERO-DAY' if score > 0.8 else
            '🟠 CRITICAL' if score > 0.7 else
            '🟡 SUSPICIOUS' if score > 0.5 else
            '🟢 NORMAL'
            for score in anomaly_scores
        ]
        
        return results
    
    def evaluate_on_attacks(self, attack_samples):
        """Evaluate how well the GAN detects attacks"""
        if not self.is_trained:
            print("❌ GAN not trained yet!")
            return None
        
        # Scale attack samples
        attack_scaled = self.scaler.transform(attack_samples)
        
        # Get normality scores
        normality_scores = self.discriminator.predict(attack_scaled, verbose=0)
        anomaly_scores = 1 - normality_scores.flatten()
        
        print("\n" + "="*60)
        print("📊 ZERO-DAY DETECTION EVALUATION ON ATTACKS")
        print("="*60)
        print(f"   Mean anomaly score for attacks: {anomaly_scores.mean():.4f}")
        print(f"   Detection rate (score > 0.7): {(anomaly_scores > 0.7).mean()*100:.2f}%")
        print(f"   Detection rate (score > 0.8): {(anomaly_scores > 0.8).mean()*100:.2f}%")
        
        return anomaly_scores
    
    def generate_zero_day_samples(self, n_samples=100):
        """Generate synthetic samples for testing"""
        if not self.is_trained:
            print("❌ GAN not trained yet!")
            return None
        
        noise = np.random.normal(0, 1, (n_samples, self.latent_dim))
        generated = self.generator.predict(noise, verbose=0)
        
        # Inverse transform to get original scale
        generated = self.scaler.inverse_transform(generated)
        
        df = pd.DataFrame(generated, columns=self.feature_cols)
        df['generated_by'] = 'GAN'
        df['type'] = 'synthetic_normal'
        
        return df
    
    def save_models(self, suffix='final'):
        """Save all GAN models"""
        os.makedirs(self.model_path, exist_ok=True)
        
        gen_path = os.path.join(self.model_path, f'generator_{suffix}.keras')
        disc_path = os.path.join(self.model_path, f'discriminator_{suffix}.keras')
        gan_path = os.path.join(self.model_path, f'gan_{suffix}.keras')
        scaler_path = os.path.join(self.model_path, f'gan_scaler_{suffix}.joblib')
        
        self.generator.save(gen_path)
        self.discriminator.save(disc_path)
        self.gan.save(gan_path)
        joblib.dump(self.scaler, scaler_path)
        
        print(f"💾 GAN models saved to {self.model_path} (suffix: {suffix})")
    
    def load_models(self, suffix='final'):
        """Load trained GAN models"""
        try:
            gen_path = os.path.join(self.model_path, f'generator_{suffix}.keras')
            disc_path = os.path.join(self.model_path, f'discriminator_{suffix}.keras')
            gan_path = os.path.join(self.model_path, f'gan_{suffix}.keras')
            scaler_path = os.path.join(self.model_path, f'gan_scaler_{suffix}.joblib')
            
            if all(os.path.exists(p) for p in [gen_path, disc_path, gan_path, scaler_path]):
                self.generator = models.load_model(gen_path)
                self.discriminator = models.load_model(disc_path)
                self.gan = models.load_model(gan_path)
                self.scaler = joblib.load(scaler_path)
                self.is_trained = True
                print(f"📂 GAN models loaded from {self.model_path} (suffix: {suffix})")
                return True
            return False
        except Exception as e:
            print(f"❌ Error loading GAN models: {e}")
            return False