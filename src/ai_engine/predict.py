#!/usr/bin/env python3
"""
ML Inference Engine for ANDS
Loads model and provides prediction API
"""
import joblib
import pandas as pd
import numpy as np
from pathlib import Path

class DDoSDetector:
    def __init__(self, model_path=None, encoder_path=None, threshold=0.5):
        """Initialize the DDoS detector with trained model"""
        if model_path is None:
            model_path = Path(__file__).parent.parent.parent / 'data' / 'raw' / 'cicddos2019' / 'xgboost_ddos_model.pkl'
        if encoder_path is None:
            encoder_path = Path(__file__).parent.parent.parent / 'data' / 'raw' / 'cicddos2019' / 'label_encoder.pkl'
        
        self.model = joblib.load(model_path)
        self.encoder = joblib.load(encoder_path)
        self.feature_names = self.model.feature_names_in_
        self.threshold = threshold  # Confidence threshold for "Attack"
        
        print(f"✅ Loaded DDoS Detector with {len(self.feature_names)} features")
        print(f"📊 Attack types: {list(self.encoder.classes_)}")
    
    def predict(self, features_dict):
        """
        Predict if a flow is DDoS or Benign
        
        Args:
            features_dict: Dictionary of feature_name -> value
        
        Returns:
            dict: {
                'prediction': 'Benign' or 'Attack',
                'attack_type': 'LDAP' or 'SYN' or None,
                'confidence': float (0-1),
                'is_attack': bool,
                'probability': {'Benign': 0.0, 'Attack': 0.0}
            }
        """
        # Convert to DataFrame
        if isinstance(features_dict, dict):
            full_dict = {feat: features_dict.get(feat, 0) for feat in self.feature_names}
            df = pd.DataFrame([full_dict])
        else:
            raise ValueError("Input must be dict")
        
        # Predict
        pred_encoded = self.model.predict(df)[0]
        pred_proba = self.model.predict_proba(df)[0]
        
        # Decode
        pred_label = self.encoder.inverse_transform([pred_encoded])[0]
        confidence = float(pred_proba[pred_encoded])
        
        # Check if it's an attack (any class that's not 'Benign')
        is_attack = pred_label != 'Benign'
        attack_prob = 1 - pred_proba[list(self.encoder.classes_).index('Benign')] if 'Benign' in self.encoder.classes_ else 0
        
        # For binary decision, use threshold or attack probability
        if is_attack:
            result_label = 'Attack'
            result_confidence = max(confidence, attack_prob)
        else:
            result_label = 'Benign'
            result_confidence = confidence
        
        return {
            'prediction': result_label,
            'attack_type': pred_label if is_attack else None,
            'confidence': result_confidence,
            'is_attack': is_attack,
            'probability': {
                'Benign': float(1 - attack_prob),
                'Attack': float(attack_prob)
            },
            'details': {
                'predicted_class': pred_label,
                'class_confidence': confidence,
                'all_probabilities': {
                    cls: float(proba) for cls, proba in zip(self.encoder.classes_, pred_proba)
                }
            }
        }
    
    def predict_batch(self, df):
        """Predict multiple flows at once"""
        # Ensure all features exist
        for feat in self.feature_names:
            if feat not in df.columns:
                df[feat] = 0
        
        X = df[self.feature_names]
        preds = self.model.predict(X)
        probas = self.model.predict_proba(X)
        
        results = []
        for i, pred in enumerate(preds):
            pred_label = self.encoder.inverse_transform([pred])[0]
            is_attack = pred_label != 'Benign'
            attack_prob = 1 - probas[i][list(self.encoder.classes_).index('Benign')] if 'Benign' in self.encoder.classes_ else 0
            
            results.append({
                'prediction': 'Attack' if is_attack else 'Benign',
                'attack_type': pred_label if is_attack else None,
                'confidence': max(probas[i][pred], attack_prob),
                'is_attack': is_attack
            })
        return results

# Test the detector
if __name__ == "__main__":
    detector = DDoSDetector()
    
    # Test with the attack features that worked
    print("\n🔴 Testing Attack Detection:")
    attack_features = {feat: 0 for feat in detector.feature_names}
    # Set attack features from your successful test
    attack_features['URG Flag Count'] = 0
    attack_features['Bwd Packets/s'] = 0
    attack_features['ACK Flag Count'] = 0
    attack_features['Bwd Packet Length Max'] = 0
    attack_features['Avg Packet Size'] = 2208
    
    result = detector.predict(attack_features)
    print(f"  Prediction: {result['prediction']}")
    print(f"  Attack Type: {result['attack_type']}")
    print(f"  Confidence: {result['confidence']:.4f}")
    print(f"  Is Attack: {result['is_attack']}")
    print(f"  Attack Probability: {result['probability']['Attack']:.4f}")
    
    # Test a benign flow
    print("\n🟢 Testing Benign Detection:")
    benign_features = {feat: 0 for feat in detector.feature_names}
    # Set realistic benign values
    benign_features['Avg Packet Size'] = 500
    
    result = detector.predict(benign_features)
    print(f"  Prediction: {result['prediction']}")
    print(f"  Confidence: {result['confidence']:.4f}")
    print(f"  Attack Probability: {result['probability']['Attack']:.4f}")
