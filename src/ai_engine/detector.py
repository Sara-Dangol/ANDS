#!/usr/bin/env python3
"""
Dynamic DDoS Detector - Confidence based on flow characteristics
"""
import joblib
import pandas as pd
import numpy as np
from pathlib import Path

class DynamicDDoSDetector:
    def __init__(self, model_path=None, scaler_path=None):
        base_path = Path(__file__).parent.parent.parent / 'data' / 'raw' / 'cicddos2019'
        
        if model_path is None:
            model_path = base_path / 'xgboost_binary_model.pkl'
        if scaler_path is None:
            scaler_path = base_path / 'scaler.pkl'
        
        self.model = joblib.load(model_path)
        self.scaler = joblib.load(scaler_path)
        self.feature_names = self.model.feature_names_in_
        
        # Dynamic thresholds based on flow characteristics
        self.base_threshold = 0.65
        self.min_threshold = 0.50
        self.max_threshold = 0.85
        
        print(f"✅ Loaded Dynamic DDoS Detector")
        print(f"   Features: {len(self.feature_names)}")
        print(f"   Base Threshold: {self.base_threshold}")
        print(f"   Dynamic Range: {self.min_threshold} - {self.max_threshold}")
    
    def predict(self, features_dict):
        """Predict with dynamic confidence based on flow metrics"""
        full_dict = {feat: features_dict.get(feat, 0) for feat in self.feature_names}
        df = pd.DataFrame([full_dict])
        
        X_scaled = self.scaler.transform(df)
        proba = self.model.predict_proba(X_scaled)[0]
        base_attack_prob = float(proba[1])
        
        # ===== DYNAMIC CONFIDENCE ADJUSTMENT =====
        # 1. Packet count factor
        packet_count = features_dict.get('Flow Packets/s', 0)
        if packet_count > 1000:
            packet_factor = min(1.0, 0.3 + (packet_count / 5000) * 0.7)
        elif packet_count > 100:
            packet_factor = 0.5 + (packet_count / 1000) * 0.3
        else:
            packet_factor = 0.2 + (packet_count / 100) * 0.3
        
        # 2. Packet size factor
        avg_packet_size = features_dict.get('Avg Packet Size', 0)
        if avg_packet_size > 1400:
            size_factor = min(0.9, 0.4 + (avg_packet_size - 1400) / 800 * 0.5)
        elif avg_packet_size > 500:
            size_factor = 0.3 + (avg_packet_size - 500) / 900 * 0.4
        else:
            size_factor = 0.2
        
        # 3. Flow duration factor
        duration = features_dict.get('Flow Duration', 0)
        if duration > 10:
            duration_factor = min(0.9, 0.3 + duration / 100 * 0.6)
        elif duration > 1:
            duration_factor = 0.3 + duration / 10 * 0.3
        else:
            duration_factor = 0.1
        
        # 4. Combined dynamic confidence
        dynamic_factor = (packet_factor * 0.4 + size_factor * 0.35 + duration_factor * 0.25)
        attack_prob = base_attack_prob * 0.6 + dynamic_factor * 0.4
        attack_prob = max(0.01, min(0.95, attack_prob))
        
        # Determine threshold
        if packet_count > 500 and avg_packet_size > 1400:
            threshold = self.min_threshold + 0.05
        elif packet_count < 50 or avg_packet_size < 200:
            threshold = self.max_threshold - 0.05
        else:
            threshold = self.base_threshold
        
        is_attack = attack_prob > threshold
        confidence = attack_prob if is_attack else 1 - attack_prob
        
        return {
            'is_attack': bool(is_attack),
            'prediction': 'Attack' if is_attack else 'Benign',
            'attack_probability': attack_prob,
            'confidence': confidence,
            'threshold_used': threshold,
            'dynamic_factors': {
                'packet_count_factor': packet_factor,
                'packet_size_factor': size_factor,
                'duration_factor': duration_factor,
                'base_probability': base_attack_prob
            }
        }

