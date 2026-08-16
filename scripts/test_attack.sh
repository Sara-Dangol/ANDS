#!/bin/bash
echo "🔥 Starting Attack Test..."
echo "Launching ICMP flood for 30 seconds..."

sudo python3 -c "
from mininet.net import Mininet
from mininet.cli import CLI
from mininet.log import setLogLevel
import time

setLogLevel('info')
net = Mininet()
net.addController('c0')
h1 = net.addHost('h1', ip='10.0.0.1')
h2 = net.addHost('h2', ip='10.0.0.2')
s1 = net.addSwitch('s1')
net.addLink(h1, s1)
net.addLink(h2, s1)
net.start()

print('🔥 Launching 30-second attack...')
h1.cmd('ping -s 1472 -f -c 30000 10.0.0.2 &')
time.sleep(30)
print('✅ Attack complete!')

net.stop()
"

echo "✅ Test complete!"

