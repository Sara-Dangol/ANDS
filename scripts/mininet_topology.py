#!/usr/bin/env python3
"""
Fat-Tree Topology for ANDS Project
Creates a 4-pod fat-tree with 16 hosts and Open vSwitches
"""

from mininet.topo import Topo
from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel, info

class FatTreeTopo(Topo):
    """4-Pod Fat-Tree Topology"""
    
    def build(self):
        # Core switches (2)
        core1 = self.addSwitch('c1', protocols='OpenFlow13')
        core2 = self.addSwitch('c2', protocols='OpenFlow13')
        
        # Aggregation switches (4)
        aggr1 = self.addSwitch('a1', protocols='OpenFlow13')
        aggr2 = self.addSwitch('a2', protocols='OpenFlow13')
        aggr3 = self.addSwitch('a3', protocols='OpenFlow13')
        aggr4 = self.addSwitch('a4', protocols='OpenFlow13')
        
        # Edge switches (8)
        edge1 = self.addSwitch('e1', protocols='OpenFlow13')
        edge2 = self.addSwitch('e2', protocols='OpenFlow13')
        edge3 = self.addSwitch('e3', protocols='OpenFlow13')
        edge4 = self.addSwitch('e4', protocols='OpenFlow13')
        edge5 = self.addSwitch('e5', protocols='OpenFlow13')
        edge6 = self.addSwitch('e6', protocols='OpenFlow13')
        edge7 = self.addSwitch('e7', protocols='OpenFlow13')
        edge8 = self.addSwitch('e8', protocols='OpenFlow13')
        
        # Connect core to aggregation
        self.addLink(core1, aggr1)
        self.addLink(core1, aggr2)
        self.addLink(core1, aggr3)
        self.addLink(core1, aggr4)
        self.addLink(core2, aggr1)
        self.addLink(core2, aggr2)
        self.addLink(core2, aggr3)
        self.addLink(core2, aggr4)
        
        # Connect aggregation to edge
        # Pod 1
        self.addLink(aggr1, edge1)
        self.addLink(aggr1, edge2)
        self.addLink(aggr2, edge1)
        self.addLink(aggr2, edge2)
        
        # Pod 2
        self.addLink(aggr2, edge3)
        self.addLink(aggr2, edge4)
        self.addLink(aggr3, edge3)
        self.addLink(aggr3, edge4)
        
        # Pod 3
        self.addLink(aggr3, edge5)
        self.addLink(aggr3, edge6)
        self.addLink(aggr4, edge5)
        self.addLink(aggr4, edge6)
        
        # Pod 4
        self.addLink(aggr4, edge7)
        self.addLink(aggr4, edge8)
        self.addLink(aggr1, edge7)
        self.addLink(aggr1, edge8)
        
        # Add hosts to edge switches (2 per edge)
        for i, edge in enumerate([edge1, edge2, edge3, edge4, edge5, edge6, edge7, edge8]):
            h1 = self.addHost(f'h{i*2+1}', ip=f'10.0.0.{i*2+1}/24')
            h2 = self.addHost(f'h{i*2+2}', ip=f'10.0.0.{i*2+2}/24')
            self.addLink(edge, h1)
            self.addLink(edge, h2)

def run_topology():
    """Run the Fat-Tree topology with Ryu controller"""
    setLogLevel('info')
    
    info('🔄 Creating Fat-Tree Topology...\n')
    topo = FatTreeTopo()
    
    # Connect to Ryu controller (running on localhost:6653)
    net = Mininet(topo=topo, controller=RemoteController('ryu', ip='127.0.0.1', port=6653), switch=OVSSwitch)
    
    info('🚀 Starting network...\n')
    net.start()
    
    info('✅ Network started! Testing connectivity...\n')
    net.pingAll()
    
    info('\n📡 Network ready!')
    info('\n   Ryu controller must be running on port 6653')
    info('\n   Access CLI with: exit to quit\n')
    
    CLI(net)
    
    info('🛑 Stopping network...\n')
    net.stop()

if __name__ == '__main__':
    run_topology()
