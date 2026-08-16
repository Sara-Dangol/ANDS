#!/usr/bin/env python3
"""
Binary DDoS Detector - Fixed Version
"""
import joblib
import pandas as pd
import numpy as np
from pathlib import Path

class BinaryDDoSDetector:
    def __init__(self):
        base_path = Path(__file__).parent.parent.parent / 'data' / 'raw' / 'cicddos2019'
        
        self.model = joblib.load(base_path / 'xgboost_binary_realistic.pkl')
        self.scaler = joblib.load(base_path / 'scaler_binary.pkl')
        self.encoder = joblib.load(base_path / 'label_encoder_binary.pkl')
        
        # Load feature names from training data
        df = pd.read_parquet(base_path / 'cicddos2019_ml_ready.parquet')
        self.feature_names = df.drop('Label_Encoded', axis=1).columns.tolist()
        
        # Optimized threshold from training
        self.threshold = 0.55
        
        print(f"✅ Loaded Binary DDoS Detector (Realistic)")
        print(f"   Features: {len(self.feature_names)}")
        print(f"   Decision Threshold: {self.threshold}")
    
    def predict(self, features_dict):
        """Predict if flow is an attack with realistic confidence"""
        full_dict = {feat: features_dict.get(feat, 0) for feat in self.feature_names}
        df = pd.DataFrame([full_dict])
        
        # Ensure correct column order
        df = df[self.feature_names]
        
        # Scale features
        X_scaled = self.scaler.transform(df)
        
        # Get probability
        proba = self.model.predict_proba(X_scaled)[0]
        attack_prob = float(proba[1])
        
        # Apply threshold
        is_attack = attack_prob > self.threshold
        
        # Realistic confidence (scale to 0-1)
        confidence = attack_prob if is_attack else 1 - attack_prob
        
        return {
            'is_attack': bool(is_attack),
            'prediction': 'Attack' if is_attack else 'Benign',
            'attack_probability': attack_prob,
            'confidence': confidence,
            'threshold_used': self.threshold
        }
    
    def predict_batch(self, df):
        """Predict multiple flows"""
        # Ensure all features exist
        for feat in self.feature_names:
            if feat not in df.columns:
                df[feat] = 0
        
        X = df[self.feature_names]
        X_scaled = self.scaler.transform(X)
        probas = self.model.predict_proba(X_scaled)
        
        results = []
        for proba in probas:
            attack_prob = float(proba[1])
            is_attack = attack_prob > self.threshold
            results.append({
                'is_attack': bool(is_attack),
                'prediction': 'Attack' if is_attack else 'Benign',
                'attack_probability': attack_prob,
                'confidence': attack_prob if is_attack else 1 - attack_prob
            })
        return results

# Test the detector
if __name__ == "__main__":
    detector = BinaryDDoSDetector()
    
    # Test with benign features
    print("\n🟢 Testing Benign:")
    benign = {feat: 0 for feat in detector.feature_names}
    benign['Avg Packet Size'] = 500
    result = detector.predict(benign)
    print(f"   Prediction: {result['prediction']}")
    print(f"   Attack Prob: {result['attack_probability']:.4f}")
    
    # Test with attack features
    print("\n🔴 Testing Attack:")
    attack = {feat: 0 for feat in detector.feature_names}
    attack['Avg Packet Size'] = 2208
    attack['Packet Length Min'] = 1472
    attack['Fwd Packet Length Min'] = 1472
    result = detector.predict(attack)
    print(f"   Prediction: {result['prediction']}")
    print(f"   Attack Prob: {result['attack_probability']:.4f}")
