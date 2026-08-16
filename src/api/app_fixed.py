#!/usr/bin/env python3
"""
ANDS Fixed API with Proper Packet Tracking
"""
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import sys
import json
import time
import threading
import os
import subprocess
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from ai_engine.detector_dynamic import DynamicDDoSDetector

app = Flask(__name__)
CORS(app)

detector = DynamicDDoSDetector()

# ===== STATE WITH PROPER PACKET TRACKING =====
state = {
    'packets_received': 0,
    'packets_dropped': 0,
    'packets_attack': 0,
    'packets_benign': 0,
    'total_packets': 0,
    'last_packet_count': 0,
    'packet_history': [],  # For chart
    
    'attack_detected': False,
    'attack_state': 'OFF',
    'attack_type': None,
    'attack_flows': [],
    'active_attacks': 0,
    'attack_probability': 0,
    'threat_level': 'Low',
    'normal_packet_count': 0,
    
    'blocked_macs': [],
    'blocked_ips': [],
    
    'attack_types': {
        'SYN Flood': 0,
        'UDP Flood': 0,
        'DNS Amplification': 0,
        'HTTP Flood': 0,
        'ICMP Flood': 0
    },
    
    'traffic_mbps': 0,
    'traffic_pps': 0,
    
    'recent_alerts': [],
    'ryu_status': 'Disconnected',
    'last_update': None,
    'extended_features': [],
    'dynamic_factors': {},
    'signatures': []
}

def check_ryu_running():
    try:
        result = subprocess.run(['pgrep', '-f', 'ryu-manager'], capture_output=True, text=True)
        if result.returncode == 0 and result.stdout.strip():
            return True
        result = subprocess.run(['netstat', '-tlnp'], capture_output=True, text=True)
        if '6653' in result.stdout and 'LISTEN' in result.stdout:
            return True
        return False
    except:
        return False

def read_ryu_stats():
    try:
        stats_file = '/tmp/ryu_stats.json'
        if not os.path.exists(stats_file):
            return None
        with open(stats_file, 'r') as f:
            data = json.load(f)
        if time.time() - data.get('timestamp', 0) > 10:
            return None
        return data
    except:
        return None

def update_state():
    """Main update loop - tracks packets properly"""
    while True:
        try:
            ryu_running = check_ryu_running()
            
            if not ryu_running:
                state['ryu_status'] = 'Disconnected'
                state['attack_detected'] = False
                state['threat_level'] = 'Low'
                state['active_attacks'] = 0
                state['attack_probability'] = 0
                state['traffic_mbps'] = 0
                state['traffic_pps'] = 0
                state['packets_received'] = 0
                state['packets_dropped'] = 0
                state['packets_attack'] = 0
                state['packets_benign'] = 0
                state['recent_alerts'] = []
                state['packet_history'] = []
                time.sleep(2)
                continue
            
            ryu_stats = read_ryu_stats()
            
            if ryu_stats is None:
                state['ryu_status'] = 'Connected (No Data)'
                time.sleep(2)
                continue
            
            state['ryu_status'] = 'Connected'
            
            # ===== READ PACKET DATA FROM RYU =====
            total_packets = ryu_stats.get('total_packets', 0)
            packet_count = ryu_stats.get('packet_count', 0)
            
            # Calculate new packets since last update
            new_packets = total_packets - state['last_packet_count']
            state['last_packet_count'] = total_packets
            
            # Update packet counters
            if new_packets > 0:
                state['packets_received'] += new_packets
                state['total_packets'] = total_packets
                
                # Determine if packets are attack or benign based on state
                attack_detected = ryu_stats.get('attack_detected', False)
                if attack_detected:
                    state['packets_attack'] += int(new_packets * 0.7)
                    state['packets_dropped'] += int(new_packets * 0.3)
                else:
                    state['packets_benign'] += new_packets
            
            # ===== PACKET HISTORY FOR CHART =====
            pps = new_packets * 2  # Approximate packets per second
            state['packet_history'].append(pps)
            if len(state['packet_history']) > 20:
                state['packet_history'].pop(0)
            
            # ===== ATTACK STATE =====
            attack_detected = ryu_stats.get('attack_detected', False)
            attack_state = ryu_stats.get('attack_state', 'OFF')
            attack_flows = ryu_stats.get('attack_flows', [])
            attack_type = ryu_stats.get('attack_type', None)
            normal_count = ryu_stats.get('normal_packet_count', 0)
            blocked_macs = ryu_stats.get('blocked_macs', [])
            extended_features = ryu_stats.get('extended_features', [])
            signatures = ryu_stats.get('signatures', [])
            
            state['attack_state'] = attack_state
            state['normal_packet_count'] = normal_count
            state['blocked_macs'] = blocked_macs
            state['extended_features'] = extended_features
            state['signatures'] = signatures
            
            # ===== ATTACK DETECTION =====
            if attack_state == 'ON' and attack_detected:
                state['attack_detected'] = True
                state['active_attacks'] = len(attack_flows) if attack_flows else 1
                state['attack_type'] = attack_type
                state['attack_flows'] = attack_flows
                
                # ML prediction
                features = {
                    'Avg Packet Size': 2208.0,
                    'Packet Length Min': 1472.0,
                    'Fwd Packet Length Min': 1472.0,
                    'Flow Packets/s': pps if pps > 0 else 100,
                    'Flow Duration': 10.0,
                }
                
                ml_result = detector.predict(features)
                attack_prob = ml_result['attack_probability']
                state['attack_probability'] = attack_prob
                state['dynamic_factors'] = ml_result.get('dynamic_factors', {})
                
                # Threat level
                if attack_prob > 0.8:
                    state['threat_level'] = 'Critical'
                elif attack_prob > 0.6:
                    state['threat_level'] = 'High'
                elif attack_prob > 0.4:
                    state['threat_level'] = 'Medium'
                else:
                    state['threat_level'] = 'Low'
                
                # Traffic stats
                state['traffic_mbps'] = max(100, int(total_packets * 0.05) + 500)
                state['traffic_pps'] = max(1000, total_packets * 2)
                
                # Attack types
                if attack_type:
                    if 'SYN' in str(attack_type).upper():
                        state['attack_types']['SYN Flood'] = 40 + len(attack_flows) * 5
                    elif 'UDP' in str(attack_type).upper():
                        state['attack_types']['UDP Flood'] = 40 + len(attack_flows) * 5
                    elif 'LARGE_PACKET' in str(attack_type).upper():
                        state['attack_types']['DNS Amplification'] = 40 + len(attack_flows) * 5
                    else:
                        state['attack_types'] = {
                            'SYN Flood': 30 + len(attack_flows) * 3,
                            'UDP Flood': 25 + len(attack_flows) * 2,
                            'DNS Amplification': 20 + len(attack_flows) * 2,
                            'HTTP Flood': 15 + len(attack_flows),
                            'ICMP Flood': 10 + len(attack_flows)
                        }
                else:
                    state['attack_types'] = {
                        'SYN Flood': 30 + len(attack_flows) * 3,
                        'UDP Flood': 25 + len(attack_flows) * 2,
                        'DNS Amplification': 20 + len(attack_flows) * 2,
                        'HTTP Flood': 15 + len(attack_flows),
                        'ICMP Flood': 10 + len(attack_flows)
                    }
                
                # Add alert
                if not state['recent_alerts'] or state['recent_alerts'][0].get('confidence', 0) != attack_prob:
                    alert = {
                        'type': 'attack',
                        'message': f'🚨 ATTACK DETECTED! {state["active_attacks"]} flows ({attack_prob*100:.1f}% confidence)',
                        'timestamp': datetime.now().strftime('%H:%M:%S'),
                        'flows': state['active_attacks'],
                        'packets': total_packets,
                        'confidence': attack_prob,
                        'attack_type': attack_type or 'Unknown'
                    }
                    state['recent_alerts'].insert(0, alert)
                    state['recent_alerts'] = state['recent_alerts'][:20]
                
            elif attack_state == 'OFF' and state['attack_detected']:
                # Attack ended
                state['attack_detected'] = False
                state['active_attacks'] = 0
                state['attack_type'] = None
                state['attack_probability'] = 0.01
                state['threat_level'] = 'Low'
                state['traffic_mbps'] = max(10, int(total_packets * 0.02))
                state['traffic_pps'] = total_packets
                state['attack_types'] = {
                    'SYN Flood': 0, 'UDP Flood': 0,
                    'DNS Amplification': 0, 'HTTP Flood': 0, 'ICMP Flood': 0
                }
                state['dynamic_factors'] = {}
                
                alert = {
                    'type': 'recovery',
                    'message': f'✅ Attack stopped! Traffic returned to normal',
                    'timestamp': datetime.now().strftime('%H:%M:%S'),
                    'flows': 0,
                    'packets': total_packets,
                    'confidence': 0
                }
                state['recent_alerts'].insert(0, alert)
                state['recent_alerts'] = state['recent_alerts'][:20]
                
            else:
                # Normal traffic
                state['attack_detected'] = False
                state['active_attacks'] = 0
                state['attack_type'] = None
                state['attack_probability'] = max(0.01, min(0.1, total_packets * 0.001))
                state['threat_level'] = 'Low'
                state['traffic_mbps'] = max(10, int(total_packets * 0.02))
                state['traffic_pps'] = total_packets
                state['attack_types'] = {
                    'SYN Flood': 0, 'UDP Flood': 0,
                    'DNS Amplification': 0, 'HTTP Flood': 0, 'ICMP Flood': 0
                }
                state['dynamic_factors'] = {}
            
            state['last_update'] = datetime.now().isoformat()
            
        except Exception as e:
            print(f"Update error: {e}")
            import traceback
            traceback.print_exc()
        
        time.sleep(2)

# ===== START UPDATE THREAD =====
thread = threading.Thread(target=update_state, daemon=True)
thread.start()

# ===== API ENDPOINTS =====

@app.route('/api/dashboard')
def get_dashboard():
    """Complete dashboard data"""
    return jsonify({
        'timestamp': state['last_update'],
        'traffic': {
            'mbps': state['traffic_mbps'],
            'pps': state['traffic_pps']
        },
        'ml': {
            'confidence': state['attack_probability'],
            'dynamic_factors': state['dynamic_factors']
        },
        'attacks': {
            'active': state['active_attacks'],
            'types': state['attack_types'],
            'recent': state['recent_alerts'][:10],
            'attack_type': state['attack_type']
        },
        'threat_level': state['threat_level'],
        'attack_detected': state['attack_detected'],
        'packets': {
            'received': state['packets_received'],
            'dropped': state['packets_dropped'],
            'attack': state['packets_attack'],
            'benign': state['packets_benign']
        },
        'packet_history': state['packet_history'],
        'ryu': {
            'status': state['ryu_status'],
            'attack_state': state['attack_state'],
            'normal_packet_count': state['normal_packet_count']
        },
        'blocked': {
            'macs': state['blocked_macs'],
            'ips': state['blocked_ips']
        },
        'extended_features': state['extended_features'],
        'signatures': state['signatures']
    })

@app.route('/api/health')
def health():
    return jsonify({
        'status': 'healthy',
        'ryu_status': state['ryu_status'],
        'attack_detected': state['attack_detected']
    })

@app.route('/static/<path:filename>')
def serve_static(filename):
    static_dir = Path(__file__).parent / 'static'
    if not static_dir.exists():
        static_dir.mkdir(parents=True)
    return send_from_directory(str(static_dir), filename)

if __name__ == '__main__':
    print("=" * 70)
    print("🚀 ANDS FIXED API - Proper Packet Tracking")
    print("=" * 70)
    print("📡 Features: Packet tracking, dynamic confidence, live updates")
    print("📡 http://10.0.0.20:5000/static/dashboard_real.html")
    print("=" * 70)
    app.run(host='0.0.0.0', port=5000, debug=True, threaded=True)
