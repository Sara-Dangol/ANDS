#!/usr/bin/env python3
"""
Ryu Controller with MAC Blocking using Direct MAC Extraction
"""
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, arp, ipv4
from ryu.lib import hub
import json
import time
import os
from collections import defaultdict

class RyuMACFinal(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(RyuMACFinal, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.datapaths = {}
        self.stats_file = '/tmp/ryu_stats.json'
        
        # ===== MAC-IP MAPPING (Learned from ARP) =====
        self.mac_ip_map = {}  # {ip: mac}
        self.ip_mac_map = {}  # {mac: ip}
        
        self.blocked_macs = set()
        self.blocked_ips = set()
        self.blocked_history = []
        
        self.attack_threshold = 10
        self.large_packet_threshold = 1000
        
        self.attack_state = False
        self.normal_packet_count = 0
        self.cooldown_seconds = 3
        self.attack_sources = set()
        self.attack_flows = []
        self.mitigation_complete = False
        
        self.monitor_thread = hub.spawn(self._monitor)
        self.logger.info("🛡️ Ryu MAC Final V2 Started")
        self.logger.info("📋 Blocking MACs using direct MAC extraction from flows")

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
        self._add_flow(datapath, 0, match, actions)
        
        self.datapaths[datapath.id] = datapath
        self.logger.info("✅ Switch %s connected", datapath.id)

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
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        
        if mac_address and mac_address not in self.blocked_macs:
            match = parser.OFPMatch(eth_src=mac_address)
            self._add_flow(datapath, 100, match, [])
            self.blocked_macs.add(mac_address)
            self.blocked_history.append({
                'type': 'mac',
                'address': mac_address,
                'timestamp': time.time(),
                'flow_info': flow_info
            })
            self.logger.info("🔴 DROP rule for MAC: %s", mac_address)
            return True
        elif ip_address and ip_address not in self.blocked_ips:
            match = parser.OFPMatch(ipv4_src=ip_address)
            self._add_flow(datapath, 100, match, [])
            self.blocked_ips.add(ip_address)
            self.blocked_history.append({
                'type': 'ip',
                'address': ip_address,
                'timestamp': time.time(),
                'flow_info': flow_info
            })
            self.logger.info("🔴 DROP rule for IP: %s", ip_address)
            return True
        return False

    def _get_ip_from_mac(self, mac):
        return self.ip_mac_map.get(mac, None)

    def _learn_mac_ip(self, src_mac, src_ip):
        if src_ip and src_mac:
            self.mac_ip_map[src_ip] = src_mac
            self.ip_mac_map[src_mac] = src_ip
            self.logger.info("📝 Learned: %s → %s", src_ip, src_mac)

    def _extract_mac_from_stat(self, stat):
        """Extract MAC directly from flow statistics"""
        try:
            if hasattr(stat.match, 'eth_src'):
                return stat.match.eth_src
        except:
            pass
        
        try:
            match_str = str(stat.match)
            if 'eth_src' in match_str:
                parts = match_str.split('eth_src=')
                if len(parts) > 1:
                    mac = parts[1].split(',')[0].strip()
                    return mac
        except:
            pass
        
        return None

    def _extend_features(self, stat):
        packet_count = stat.packet_count
        byte_count = stat.byte_count
        duration = stat.duration_sec if stat.duration_sec > 0 else 0.001
        
        avg_packet_size = byte_count / packet_count if packet_count > 0 else 0
        packets_per_second = packet_count / duration if duration > 0 else 0
        
        return {
            'avg_packet_size': avg_packet_size,
            'packets_per_second': packets_per_second,
            'packet_count': packet_count,
            'byte_count': byte_count,
            'duration': duration
        }

    def _detect_attack(self, stat, extended_features):
        if extended_features['avg_packet_size'] > self.large_packet_threshold:
            if stat.packet_count > self.attack_threshold:
                return True, "large_packet"
        return False, None

    def _monitor(self):
        while True:
            try:
                for dp in self.datapaths.values():
                    self._request_stats(dp)
            except Exception as e:
                self.logger.error("Monitor error: %s", e)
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
        blocked_count = 0

        for stat in body:
            extended = self._extend_features(stat)
            total_packets += stat.packet_count
            total_bytes += stat.byte_count
            
            is_attack, attack_type = self._detect_attack(stat, extended)
            
            if is_attack:
                # ===== EXTRACT MAC DIRECTLY FROM FLOW =====
                mac = self._extract_mac_from_stat(stat)
                
                # ===== GET IP FROM LEARNED MAPPING (optional) =====
                ip = None
                if mac:
                    ip = self._get_ip_from_mac(mac)
                    if ip:
                        self.logger.info("🔍 Found IP %s for MAC %s from learned mapping", ip, mac)
                    else:
                        self.logger.info("ℹ️ No IP learned for MAC %s yet", mac)
                
                flow_info = {
                    'packet_count': stat.packet_count,
                    'byte_count': stat.byte_count,
                    'avg_packet_size': extended['avg_packet_size'],
                    'attack_type': attack_type,
                    'source_mac': mac,
                    'source_ip': ip
                }
                
                attack_flows.append(flow_info)
                attack_detected = True
                
                # ===== BLOCK THE MAC =====
                if mac and mac not in self.blocked_macs:
                    self._add_drop_rule(datapath, mac_address=mac, flow_info=flow_info)
                    blocked_count += 1
                    self.attack_sources.add(mac)
                    self.logger.info("🛡️ Blocked attacker MAC: %s", mac)
                elif not mac:
                    self.logger.warning("⚠️ Cannot block attack — MAC not found in flow")

        avg_packet_size = total_bytes / total_packets if total_packets > 0 else 0
        packets_per_second = total_packets / 2

        current_time = time.time()
        
        if attack_detected and len(attack_flows) > 0:
            self.attack_state = True
            self.attack_flows = attack_flows
            self.normal_packet_count = 0
            self.mitigation_complete = False
        else:
            if self.attack_state:
                if total_packets < 5:
                    self.normal_packet_count += 1
                else:
                    self.normal_packet_count = 0
                
                if self.normal_packet_count >= self.cooldown_seconds:
                    self.attack_state = False
                    self.attack_flows = []
                    self.attack_sources.clear()
                    if not self.mitigation_complete:
                        self.mitigation_complete = True
                        self.logger.info("✅ ATTACK MITIGATED! %s MACs blocked", len(self.blocked_macs))

        stats = {
            'timestamp': current_time,
            'switches': len(self.datapaths),
            'flows': len(body),
            'total_packets': total_packets,
            'total_bytes': total_bytes,
            'avg_packet_size': avg_packet_size,
            'packets_per_second': packets_per_second,
            'attack_detected': self.attack_state,
            'attack_flows': self.attack_flows,
            'attack_state': 'ON' if self.attack_state else 'OFF',
            'normal_packet_count': self.normal_packet_count,
            'blocked_macs': list(self.blocked_macs),
            'blocked_ips': list(self.blocked_ips),
            'blocked_count': len(self.blocked_macs),
            'blocked_history': self.blocked_history[-5:],
            'mitigation_complete': self.mitigation_complete,
            'active_attacks': len(self.attack_sources),
            'mac_ip_map': self.ip_mac_map
        }
        
        with open(self.stats_file, 'w') as f:
            json.dump(stats, f, indent=2)

        if self.attack_state:
            self.logger.info("🚨 ATTACK ACTIVE: %s flows, %s MACs blocked", len(self.attack_flows), len(self.blocked_macs))
        else:
            self.logger.info("✅ NORMAL: %s packets", total_packets)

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

        # ===== LEARN MAC-IP FROM ARP =====
        arp_pkt = pkt.get_protocol(arp.arp)
        if arp_pkt:
            src_ip = arp_pkt.src_ip
            src_mac = arp_pkt.src_mac
            self._learn_mac_ip(src_mac, src_ip)

        # Also learn from IP packets
        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        if ip_pkt:
            src_ip = ip_pkt.src
            self._learn_mac_ip(src, src_ip)

        # Drop packets from blocked MACs
        if src in self.blocked_macs:
            self.logger.info("🚫 Dropped packet from blocked MAC: %s", src)
            return

        dpid = datapath.id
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
