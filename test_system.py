#!/usr/bin/env python3
"""
End-to-End Test for ANDS System
Tests the complete pipeline
"""
import requests
import time
import json

API_URL = "http://localhost:5000"

def test_api():
    """Test API is working"""
    print("\n" + "=" * 60)
    print("🛡️ ANDS System Test")
    print("=" * 60)
    
    # 1. Check API health
    print("\n📡 Testing API Health...")
    try:
        response = requests.get(f"{API_URL}/health")
        health = response.json()
        print(f"   ✅ API Status: {health['status']}")
        print(f"   ✅ Model: {health['model']}")
        print(f"   ✅ Features: {health['features']}")
    except Exception as e:
        print(f"   ❌ API not responding: {e}")
        return False
    
    # 2. Test benign flow
    print("\n🟢 Testing Benign Flow...")
    benign = {
        "Avg Packet Size": 500,
        "Packet Length Min": 64,
        "Fwd Packet Length Min": 64
    }
    response = requests.post(f"{API_URL}/api/predict", json=benign)
    result = response.json()
    print(f"   Prediction: {result['prediction']}")
    print(f"   Attack Probability: {result['attack_probability']:.4f}")
    
    # 3. Test attack flow
    print("\n🔴 Testing Attack Flow...")
    attack = {
        "Avg Packet Size": 2208,
        "Packet Length Min": 1472,
        "Fwd Packet Length Min": 1472
    }
    response = requests.post(f"{API_URL}/api/predict", json=attack)
    result = response.json()
    print(f"   Prediction: {result['prediction']}")
    print(f"   Attack Probability: {result['attack_probability']:.4f}")
    if result['is_attack']:
        print("   🚨 ATTACK DETECTED! Block rule would be installed.")
    
    # 4. Test real attack pattern
    print("\n🔴 Testing Real Attack Pattern...")
    response = requests.get(f"{API_URL}/api/test")
    data = response.json()
    print(f"   Test: {data['test']}")
    print(f"   Result: {data['result']['prediction']}")
    print(f"   Confidence: {data['result']['confidence']:.4f}")
    
    print("\n" + "=" * 60)
    print("✅ System test complete!")
    print("=" * 60)
    return True

if __name__ == "__main__":
    test_api()
