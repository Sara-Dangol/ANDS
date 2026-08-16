#!/usr/bin/env python3
"""
Retrain Binary Model with Proper DataFrame (Preserves Feature Names)
"""
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score
import xgboost as xgb
import joblib
import warnings
warnings.filterwarnings('ignore')

print("=" * 60)
print("🔄 Retraining Binary Model with DataFrame")
print("=" * 60)

# Load data
df = pd.read_parquet('cicddos2019_ml_ready.parquet')
print(f"\n📊 Loaded {len(df)} samples")

# Separate features and labels
X = df.drop('Label_Encoded', axis=1)
y = (df['Label_Encoded'] > 0).astype(int)

print(f"   Benign (0): {sum(y == 0)} ({sum(y == 0)/len(y)*100:.1f}%)")
print(f"   Attack (1): {sum(y == 1)} ({sum(y == 1)/len(y)*100:.1f}%)")

# Split (preserve as DataFrames)
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.3, random_state=42, stratify=y
)

print(f"\n📊 Training: {len(X_train)} samples")
print(f"   Test: {len(X_test)} samples")

# Scale (but keep as DataFrame)
scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)

# Convert back to DataFrame with column names
X_train_scaled_df = pd.DataFrame(X_train_scaled, columns=X_train.columns)
X_test_scaled_df = pd.DataFrame(X_test_scaled, columns=X_test.columns)

# Train
print("\n🔧 Training Regularized XGBoost...")
model = xgb.XGBClassifier(
    n_estimators=60,
    max_depth=3,
    learning_rate=0.05,
    reg_alpha=1.0,
    reg_lambda=1.5,
    subsample=0.6,
    colsample_bytree=0.6,
    min_child_weight=4,
    scale_pos_weight=sum(y_train == 0) / sum(y_train == 1),
    random_state=42,
    use_label_encoder=False,
    eval_metric='logloss'
)

# Train with DataFrame (preserves feature names)
model.fit(X_train_scaled_df, y_train)

# Evaluate
y_pred = model.predict(X_test_scaled_df)
y_pred_proba = model.predict_proba(X_test_scaled_df)[:, 1]

print("\n📊 Classification Report:")
print(classification_report(y_test, y_pred, target_names=['Benign', 'Attack']))

cm = confusion_matrix(y_test, y_pred)
tn, fp, fn, tp = cm.ravel()

precision = tp / (tp + fp) if (tp + fp) > 0 else 0
recall = tp / (tp + fn) if (tp + fn) > 0 else 0
f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0
auc = roc_auc_score(y_test, y_pred_proba)

print(f"\n🎯 Metrics:")
print(f"   Precision: {precision:.4f}")
print(f"   Recall: {recall:.4f}")
print(f"   F1-Score: {f1:.4f}")
print(f"   ROC-AUC: {auc:.4f}")

print(f"\n📊 Confusion Matrix:")
print(f"   True Negatives: {tn}")
print(f"   False Positives: {fp}  ⚠️ False Alarms!")
print(f"   False Negatives: {fn}  ⚠️ Missed Attacks!")
print(f"   True Positives: {tp}")

# Save model and scaler
joblib.dump(model, 'xgboost_binary_model.pkl')
joblib.dump(scaler, 'scaler.pkl')

print("\n💾 Saved model to 'xgboost_binary_model.pkl'")
print("💾 Saved scaler to 'scaler.pkl'")
print("💾 Model feature names:", len(model.feature_names_in_))
print("=" * 60)
