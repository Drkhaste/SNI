import sys
import platform
from abc import ABC, abstractmethod

if platform.system() == "Windows":
    from pydivert import WinDivert, Packet
else:
    from scapy.all import sniff, send, IP, TCP, conf
    # Scapy doesn't have a direct 'Packet' class like pydivert that handles everything
    # We'll use scapy's native packets and wrap them if necessary,
    # but for now let's just ensure the base class is flexible.
    Packet = object

class TcpInjector(ABC):
    def __init__(self, w_filter: str):
        self.w_filter = w_filter
        self.w = None
        if platform.system() == "Windows":
            from pydivert import WinDivert
            self.w = WinDivert(w_filter)

    @abstractmethod
    def inject(self, packet):
        sys.exit("Not implemented")

    def run(self):
        if platform.system() == "Windows":
            with self.w:
                while True:
                    packet = self.w.recv(65575)
                    self.inject(packet)
        else:
            # Linux implementation using Scapy sniff
            # Note: Scapy sniff doesn't 'intercept' (block) packets by default.
            # To truly intercept on Linux, one would use NetfilterQueue.
            # For this SNI spoofing method, often sniffing is enough if we just want to react.
            # However, pydivert's filter is BPF-like. Scapy uses BPF too.

            # Convert WinDivert filter to BPF if possible, or just pass it through
            # if it's already BPF-compatible. WinDivert filters are NOT BPF.
            # Example: "tcp and ((ip.SrcAddr == ...))" -> "tcp and ((src host ...))"
            bpf_filter = self.w_filter.replace("ip.SrcAddr == ", "src host ").replace("ip.DstAddr == ", "dst host ")
            bpf_filter = bpf_filter.replace("(", "").replace(")", "") # Simple cleanup for now

            print(f"Starting Scapy sniff with filter: {bpf_filter}")
            sniff(filter=bpf_filter, prn=self.inject, store=0)

    def send(self, packet, is_new_packet=False):
        if platform.system() == "Windows":
            self.w.send(packet, is_new_packet)
        else:
            # For Linux/Scapy
            from scapy.all import send
            send(packet, verbose=False)
