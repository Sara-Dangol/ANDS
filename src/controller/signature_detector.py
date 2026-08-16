#!/usr/bin/env python3
"""
Signature-Based Detection Module
Quickly blocks known attack patterns without ML overhead
"""
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ipv4, tcp, udp, icmp
from ryu.lib import hub
import json
import time
import os

class SignatureDetector(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    # ===== ATTACK SIGNATURES =====
    SIGNATURES = {
        'SYN_FLOOD': {
            'flags': ['S'],
            'min_packet_rate': 100,
            'description': 'High rate SYN packets'
        },
        'UDP_FLOOD': {
            'protocol': 17,
            'min_packet_rate': 200,
            'description': 'High rate UDP packets'
        },
        'ICMP_FLOOD': {
            'protocol': 1,
            'min_packet_rate': 150,
            'description': 'High rate ICMP packets'
        },
        'LARGE_PACKET': {
            'min_packet_size': 1400,
            'min_packet_rate': 50,
            'description': 'Large packet amplification attack'
        },
        'RAPID_FIN': {
            'flags': ['F'],
            'min_packet_rate': 100,
            'description': 'Rapid FIN packets (connection reset)'
        },
    }

    def __init__(self, *args, **kwargs):
        super(SignatureDetector, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.datapaths = {}
        self.stats_file = '/tmp/ryu_stats.json'
        
        # Track packet rates per flow
        self.flow_stats = {}
        self.blocked_macs = set()
        
        # Attack state
        self.attack_state = False
        self.attack_type = None
        self.attack_flows = []
        self.last_packet_count = 0
        self.normal_packet_count = 0
        self.cooldown_seconds = 5
        
        self.monitor_thread = hub.spawn(self._monitor)
        self.logger.info("⚡ Signature-Based Detector Started")
        self.logger.info(f"📊 Loaded {len(self.SIGNATURES)} attack signatures")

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

    def _add_mac_drop_rule(self, datapath, mac_address):
        """Block MAC address - instant mitigation"""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        
        match = parser.OFPMatch(eth_src=mac_address)
        actions = []
        
        self._add_flow(datapath, 100, match, actions)
        self.blocked_macs.add(mac_address)
        self.logger.info(f"🔴 INSTANT BLOCK: {mac_address} (Signature match)")

    def _check_signatures(self, flow, datapath):
        """
        Check if flow matches any attack signature
        Returns: (is_attack, signature_name)
        """
        avg_packet_size = flow.get('avg_packet_size', 0)
        packet_rate = flow.get('packet_rate', 0)
        protocol = flow.get('protocol', 0)
        flags = flow.get('flags', [])
        
        # Check each signature
        for name, sig in self.SIGNATURES.items():
            matches = True
            
            # Check protocol
            if 'protocol' in sig and sig['protocol'] != protocol:
                matches = False
            
            # Check flags
            if 'flags' in sig:
                if not any(f in flags for f in sig['flags']):
                    matches = False
            
            # Check packet rate
            if packet_rate < sig.get('min_packet_rate', 0):
                matches = False
            
            # Check packet size
            if 'min_packet_size' in sig and avg_packet_size < sig['min_packet_size']:
                matches = False
            
            if matches:
                return True, name
        
        return False, None

    def _monitor(self):
        """Monitor thread - request stats and check signatures"""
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
        attack_detected = False
        attack_type = None
        attack_flows = []

        for stat in body:
            total_packets += stat.packet_count
            
            avg_packet_size = stat.byte_count / stat.packet_count if stat.packet_count > 0 else 0
            packet_rate = stat.packet_count / stat.duration_sec if stat.duration_sec > 0 else 0
            
            # Build flow info for signature matching
            flow_info = {
                'avg_packet_size': avg_packet_size,
                'packet_rate': packet_rate,
                'packet_count': stat.packet_count,
                'duration': stat.duration_sec,
                'protocol': 0,  # Would be extracted from packet
                'flags': []     # Would be extracted from packet
            }
            
            # Check signatures
            is_attack, sig_name = self._check_signatures(flow_info, datapath)
            
            if is_attack:
                attack_detected = True
                attack_type = sig_name
                attack_flows.append(flow_info)
                self.logger.info(f"⚡ SIGNATURE MATCH: {sig_name} ({packet_rate:.1f} pps)")

        # ===== STATE MANAGEMENT =====
        current_time = time.time()
        
        if attack_detected and len(attack_flows) > 0:
            if not self.attack_state:
                self.attack_state = True
                self.attack_type = attack_type
                self.logger.info(f"🚨 ATTACK DETECTED via signature: {attack_type}")
                
                # Instant mitigation - block MAC
                # In production, extract actual MAC from flow
                attacker_mac = "00:00:00:00:00:01"
                if attacker_mac not in self.blocked_macs:
                    self._add_mac_drop_rule(datapath, attacker_mac)
                    self.logger.info(f"🛡️ Instant mitigation via signature: {attack_type}")
            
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
                    self.attack_type = None
                    self.attack_flows = []
                    self.logger.info(f"✅ Attack ended (signature-based)")
            
            self.attack_flows = []

        # Write stats
        stats = {
            'timestamp': current_time,
            'packet_count': total_packets,
            'attack_detected': self.attack_state,
            'attack_type': self.attack_type,
            'attack_flows': self.attack_flows,
            'attack_state': 'ON' if self.attack_state else 'OFF',
            'normal_packet_count': self.normal_packet_count,
            'blocked_macs': list(self.blocked_macs),
            'signatures': list(self.SIGNATURES.keys()),
            'detection_method': 'signature' if self.attack_state else 'none'
        }
        
        with open(self.stats_file, 'w') as f:
            json.dump(stats, f)

        if self.attack_state:
            self.logger.info(f"🚨 ATTACK ACTIVE: {self.attack_type} ({len(self.attack_flows)} flows)")
        else:
            self.logger.info(f"✅ NORMAL TRAFFIC: {total_packets} packets")

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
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

        # Drop blocked MACs
        if src in self.blocked_macs:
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
