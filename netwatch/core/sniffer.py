import threading
import time
from typing import List

class Packet:
    def __init__(self, src_ip, dst_ip, protocol, length):
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.protocol = protocol
        self.length = length
        self.timestamp = time.time()

class SnifferEngine:
    def __init__(self):
        self.is_running = False
        self.packets: List[Packet] = []
        
    def start(self):
        self.is_running = True
        self.thread = threading.Thread(target=self._sniff_loop)
        self.thread.daemon = True
        self.thread.start()
        print("Sniffer engine started.")
        
    def stop(self):
        self.is_running = False
        print("Sniffer engine stopped.")
        
    def _sniff_loop(self):
        # In a real environment, we would use scapy.sniff(prn=self.process_packet)
        # Here we simulate packet capture for the portfolio demo
        import random
        protocols = ['TCP', 'UDP', 'ICMP', 'DNS', 'HTTP']
        ips = ['192.168.1.10', '192.168.1.15', '10.0.0.5', '8.8.8.8', '1.1.1.1']
        
        while self.is_running:
            time.sleep(random.uniform(0.1, 1.5))
            pkt = Packet(
                src_ip=random.choice(ips),
                dst_ip=random.choice(ips),
                protocol=random.choice(protocols),
                length=random.randint(64, 1500)
            )
            self.packets.append(pkt)
            
            # Keep only last 1000 for demo memory
            if len(self.packets) > 1000:
                self.packets.pop(0)
