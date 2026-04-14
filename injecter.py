import sys
from abc import ABC, abstractmethod
from utils.packet_wrapper import PacketWrapper

class TcpInjector(ABC):
    def __init__(self, filter_str: str, interface_ip: str = None):
        self.filter_str = filter_str
        self.interface_ip = interface_ip

    @abstractmethod
    def send(self, wrapped_packet: PacketWrapper, is_modified: bool):
        pass

    @abstractmethod
    def inject(self, wrapped_packet: PacketWrapper):
        pass

    @abstractmethod
    def run(self):
        pass

class WinTcpInjector(TcpInjector):
    def __init__(self, filter_str: str, interface_ip: str = None):
        super().__init__(filter_str, interface_ip)
        from pydivert import WinDivert
        self.w = WinDivert(filter_str)

    def send(self, wrapped_packet: PacketWrapper, is_modified: bool):
        self.w.send(wrapped_packet.packet, is_modified)

    def inject(self, wrapped_packet: PacketWrapper):
        pass

    def run(self):
        with self.w:
            for packet in self.w:
                wrapped = PacketWrapper(packet)
                self.inject(wrapped)

class LinuxTcpInjector(TcpInjector):
    def __init__(self, filter_str: str, interface_ip: str = None):
        super().__init__(filter_str, interface_ip)
        from netfilterqueue import NetfilterQueue
        self.nfqueue = NetfilterQueue()
        # We'll use a fixed queue number, e.g., 1
        self.queue_num = 1
        self.running = False

    def send(self, wrapped_packet: PacketWrapper, is_modified: bool):
        # In NetfilterQueue, if is_modified is True, we use packet.set_payload()
        # then packet.accept(). If not modified, we just packet.accept().
        # However, our PacketWrapper holds the scapy packet which is derived from the payload.
        if is_modified:
            import scapy.layers.inet
            # Recalculate checksums
            del wrapped_packet.packet[scapy.layers.inet.IP].chksum
            del wrapped_packet.packet[scapy.layers.inet.TCP].chksum
            # Update the original netfilterqueue packet
            wrapped_packet.nfq_packet.set_payload(bytes(wrapped_packet.packet))

        wrapped_packet.nfq_packet.accept()
        wrapped_packet.handled = True

    def inject(self, wrapped_packet: PacketWrapper):
        pass

    def _callback(self, nfq_packet):
        from scapy.layers.inet import IP
        packet = IP(nfq_packet.get_payload())
        wrapped = PacketWrapper(packet)
        wrapped.nfq_packet = nfq_packet
        wrapped.handled = False

        if self.interface_ip:
            wrapped.is_inbound = wrapped.dst_addr == self.interface_ip

        self.inject(wrapped)

        if not wrapped.handled:
            nfq_packet.accept()

    def run(self):
        import os
        import subprocess
        # Set up iptables rule to redirect traffic to NFQUEUE
        # The filter_str is BPF-like, but iptables needs its own flags.
        # For simplicity, we'll try to use the host and tcp info from filter_str if possible,
        # or just redirect everything matching the basic criteria.

        # In main.py we have w_filter = f"tcp and host {CONNECT_IP} and host {INTERFACE_IPV4}"
        # We need to extract CONNECT_IP.
        # For now, let's assume we can just apply a broad enough rule or the user knows.
        # Better: let's try to parse it or just use a generic rule if we can't.

        # Ideally we should use the same logic as pydivert: intercept what matches.
        # Since I know the CONNECT_IP from config in main.py, I'll pass it.
        # But here I only have filter_str.

        print(f"Setting up iptables for NFQUEUE {self.queue_num}...")
        # We'll try to extract the host from "tcp and host X and host Y"
        import re
        hosts = re.findall(r"host ([\d\.]+)", self.filter_str)

        # Base commands
        cmd_in = ["iptables", "-I", "INPUT", "-p", "tcp", "-j", "NFQUEUE", "--queue-num", str(self.queue_num)]
        cmd_out = ["iptables", "-I", "OUTPUT", "-p", "tcp", "-j", "NFQUEUE", "--queue-num", str(self.queue_num)]

        # If we have hosts, refine the rules to avoid capturing everything
        if hosts:
            # Usually one is INTERFACE_IPV4 and one is CONNECT_IP.
            # We want to capture traffic to/from CONNECT_IP.
            remote_host = hosts[0] if len(hosts) == 1 else None
            # If there are two, one might be the local IP. We want the other one.
            if len(hosts) == 2:
                if hosts[0] == self.interface_ip:
                    remote_host = hosts[1]
                else:
                    remote_host = hosts[0]

            if remote_host:
                cmd_in.extend(["-s", remote_host])
                cmd_out.extend(["-d", remote_host])

        try:
            subprocess.run(cmd_in, check=True)
            subprocess.run(cmd_out, check=True)

            self.nfqueue.bind(self.queue_num, self._callback)
            self.running = True
            print(f"NFQUEUE {self.queue_num} is running.")
            self.nfqueue.run()
        except KeyboardInterrupt:
            pass
        finally:
            print("Cleaning up iptables...")
            # Remove the rules
            cmd_in[1] = "-D"
            cmd_out[1] = "-D"
            subprocess.run(cmd_in)
            subprocess.run(cmd_out)
            self.nfqueue.unbind()

def get_tcp_injector(filter_str: str, interface_ip: str = None) -> TcpInjector:
    if sys.platform == "win32":
        return WinTcpInjector(filter_str, interface_ip)
    elif sys.platform == "linux":
        return LinuxTcpInjector(filter_str, interface_ip)
    else:
        raise NotImplementedError(f"Unsupported platform: {sys.platform}")
