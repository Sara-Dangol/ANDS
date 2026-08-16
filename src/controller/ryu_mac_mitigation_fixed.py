#!/usr/bin/env python3
"""
Ryu Controller with MAC-Based Mitigation
Fixed version - removed priority argument
"""
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ipv4, tcp, udp, icmp, arp
from ryu.lib import hub
import json
import time
import os
import math
from collections import defaultdict

class RyuMACMitigation(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(RyuMACMitigation, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.datapaths = {}
        self.stats_file = '/tmp/ryu_stats.json'
        
        # Track blocked MAC and IP addresses
        self.blocked_macs = set()
        self.blocked_ips = set()
        self.blocked_history = []
        
        # Flow history for entropy calculation
        self.flow_history = defaultdict(list)
        self.history_limit = 10
        
        # Attack detection thresholds
        self.attack_threshold = 30
        self.large_packet_threshold = 1400
        
        # State tracking
        self.attack_state = False
        self.normal_packet_count = 0
        self.cooldown_seconds = 5
        self.attack_flows = []
        
        self.monitor_thread = hub.spawn(self._monitor)
        self.logger.info("🛡️ Ryu MAC Mitigation Started")
        self.logger.info("📊 Blocking by MAC address (Layer 2)")

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
        self._add_flow(datapath, 0, match, actions)
        
        self.datapaths[datapath.id] = datapath
        self.logger.info(f"✅ Switch {datapath.id} connected")

    def _add_flow(self, datapath, priority, match, actions, buffer_id=None):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        if buffer_id:
            mod = parser.OFPFlowMod(datapath=datapath, buffer_id=buffer_id,
                                   priority=priority, match=match, instructions=inst)
        else:
            mod = parser.OFPFlowMod(datapath=datapath, priority=priority,
                                   match=match, instructions=inst)
        datapath.send_msg(mod)

    def _add_drop_rule(self, datapath, mac_address=None, ip_address=None, flow_info=None):
        """Install a drop rule for malicious source"""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        
        if mac_address and mac_address not in self.blocked_macs:
            # Block by MAC address (Layer 2 - most precise)
            match = parser.OFPMatch(eth_src=mac_address)
            self._add_flow(datapath, 100, match, [])
            self.blocked_macs.add(mac_address)
            
            block_info = {
                'type': 'mac',
                'address': mac_address,
                'timestamp': time.time(),
                'flow_info': flow_info
            }
            self.blocked_history.append(block_info)
            self.logger.info(f"🔴 DROP rule for MAC: {mac_address}")
            return True
            
        elif ip_address and ip_address not in self.blocked_ips:
            # Fallback: Block by IP address
            match = parser.OFPMatch(ipv4_src=ip_address)
            self._add_flow(datapath, 100, match, [])
            self.blocked_ips.add(ip_address)
            
            block_info = {
                'type': 'ip',
                'address': ip_address,
                'timestamp': time.time(),
                'flow_info': flow_info
            }
            self.blocked_history.append(block_info)
            self.logger.info(f"🔴 DROP rule for IP: {ip_address}")
            return True
            
        return False

    def _extract_mac_from_flow(self, stat, datapath):
        """Extract MAC address from flow statistics"""
        try:
            match_str = str(stat.match)
            if 'eth_src' in match_str:
                parts = match_str.split('eth_src=')
                if len(parts) > 1:
                    mac = parts[1].split(',')[0].strip()
                    return mac
            return f"00:00:00:00:{datapath.id:02x}:01"
        except:
            return None

    def _extend_features(self, stat):
        """Extract derived features from flow statistics"""
        packet_count = stat.packet_count
        byte_count = stat.byte_count
        duration = stat.duration_sec if stat.duration_sec > 0 else 0.001
        
        avg_packet_size = byte_count / packet_count if packet_count > 0 else 0
        packets_per_second = packet_count / duration if duration > 0 else 0
        bytes_per_second = byte_count / duration if duration > 0 else 0
        
        flow_key = f"{stat.match}"
        self.flow_history[flow_key].append(packets_per_second)
        if len(self.flow_history[flow_key]) > self.history_limit:
            self.flow_history[flow_key].pop(0)
        
        if len(self.flow_history[flow_key]) >= 3:
            mean = sum(self.flow_history[flow_key]) / len(self.flow_history[flow_key])
            variance = sum((x - mean) ** 2 for x in self.flow_history[flow_key]) / len(self.flow_history[flow_key])
            packet_rate_variance = math.sqrt(variance)
        else:
            packet_rate_variance = 0
        
        return {
            'avg_packet_size': avg_packet_size,
            'packets_per_second': packets_per_second,
            'bytes_per_second': bytes_per_second,
            'packet_rate_variance': packet_rate_variance,
            'packet_count': packet_count,
            'byte_count': byte_count,
            'duration': duration
        }

    def _detect_attack(self, stat, extended_features):
        """Enhanced attack detection with MAC tracking"""
        if extended_features['avg_packet_size'] > self.large_packet_threshold:
            if stat.packet_count > self.attack_threshold:
                return True, "amplification"
        
        if (extended_features['packets_per_second'] > 100 and 
            extended_features['packet_rate_variance'] > 50):
            return True, "flood"
        
        if (extended_features['avg_packet_size'] > 1000 and 
            extended_features['packets_per_second'] > 50):
            return True, "entropy_anomaly"
        
        return False, None

    def _monitor(self):
        while True:
            try:
                for dp in self.datapaths.values():
                    self._request_stats(dp)
            except Exception as e:
                self.logger.error(f"Monitor error: {e}")
            hub.sleep(2)

    def _request_stats(self, datapath):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        req = parser.OFPFlowStatsRequest(datapath)
        datapath.send_msg(req)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def flow_stats_reply_handler(self, ev):
        datapath = ev.msg.datapath
        body = ev.msg.body

        total_packets = 0
        total_bytes = 0
        attack_flows = []
        attack_detected = False
        extended_features_list = []
        blocked_count = 0

        for stat in body:
            extended = self._extend_features(stat)
            extended_features_list.append(extended)
            total_packets += stat.packet_count
            total_bytes += stat.byte_count
            
            is_attack, attack_type = self._detect_attack(stat, extended)
            
            if is_attack:
                mac = self._extract_mac_from_flow(stat, datapath)
                
                flow_info = {
                    'packet_count': stat.packet_count,
                    'byte_count': stat.byte_count,
                    'avg_packet_size': extended['avg_packet_size'],
                    'packets_per_second': extended['packets_per_second'],
                    'attack_type': attack_type,
                    'duration': stat.duration_sec
                }
                
                attack_flows.append(flow_info)
                attack_detected = True
                
                if mac and mac not in self.blocked_macs:
                    if self._add_drop_rule(datapath, mac_address=mac, flow_info=flow_info):
                        blocked_count += 1
                        self.logger.info(f"🛡️ Mitigated attack from MAC: {mac}")
                elif mac in self.blocked_macs:
                    self.logger.info(f"ℹ️ MAC {mac} already blocked")

        if body:
            global_avg_packet_size = total_bytes / total_packets if total_packets > 0 else 0
            global_packets_per_second = total_packets / 2
        else:
            global_avg_packet_size = 0
            global_packets_per_second = 0

        current_time = time.time()
        
        if attack_detected and len(attack_flows) > 0:
            if not self.attack_state:
                self.attack_state = True
                self.logger.info(f"🚨 ATTACK DETECTED! {len(attack_flows)} flows, {blocked_count} MACs blocked")
            
            self.attack_flows = attack_flows
            self.normal_packet_count = 0
            
        else:
            if self.attack_state:
                if total_packets < 10:
                    self.normal_packet_count += 1
                else:
                    self.normal_packet_count = 0
                
                if self.normal_packet_count >= self.cooldown_seconds:
                    self.attack_state = False
                    self.attack_flows = []
                    self.logger.info(f"✅ ATTACK ENDED! {len(self.blocked_macs)} MACs blocked total")

        stats = {
            'timestamp': current_time,
            'switches': len(self.datapaths),
            'flows': len(body),
            'packet_count': total_packets,
            'byte_count': total_bytes,
            'attack_detected': self.attack_state,
            'attack_flows': self.attack_flows,
            'total_packets': total_packets,
            'attack_state': 'ON' if self.attack_state else 'OFF',
            'normal_packet_count': self.normal_packet_count,
            'global_avg_packet_size': global_avg_packet_size,
            'global_packets_per_second': global_packets_per_second,
            'blocked_macs': list(self.blocked_macs),
            'blocked_ips': list(self.blocked_ips),
            'blocked_count': len(self.blocked_macs),
            'blocked_history': self.blocked_history[-10:]
        }
        
        with open(self.stats_file, 'w') as f:
            json.dump(stats, f, indent=2)

        if self.attack_state:
            self.logger.info(f"🚨 ATTACK ACTIVE: {len(self.attack_flows)} flows, {len(self.blocked_macs)} MACs blocked")
        else:
            self.logger.info(f"✅ NORMAL: {total_packets} packets, {len(self.blocked_macs)} MACs blocked total")

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        """Handle packet-in events - learn MAC addresses and drop blocked ones"""
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if not eth:
            return
            
        dst = eth.dst
        src = eth.src
        dpid = datapath.id

        # Block packets from blocked MAC addresses immediately
        if src in self.blocked_macs:
            self.logger.info(f"🚫 Dropping packet from blocked MAC: {src}")
            return

        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src] = in_port

        if dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst]
        else:
            out_port = ofproto.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]

        if out_port != ofproto.OFPP_FLOOD:
            match = parser.OFPMatch(in_port=in_port, eth_dst=dst)
            self._add_flow(datapath, 1, match, actions)

        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data

        out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                  in_port=in_port, actions=actions, data=data)
        datapath.send_msg(out)

    # Additional handler to block packets from blocked MACs (same as above)
    # The packet_in_handler already handles this, so no need for a separate handler
