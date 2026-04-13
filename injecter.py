import sys
import platform
from abc import ABC, abstractmethod

if platform.system() == "Windows":
    from pydivert import WinDivert, Packet
else:
    # We delay scapy imports to avoid errors if scapy is not installed on Windows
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
            from scapy.all import sniff

            # Use the filter directly as passed from main.py for Linux
            bpf_filter = self.w_filter

            print(f"Starting Scapy sniff with filter: {bpf_filter}")
            try:
                sniff(filter=bpf_filter, prn=self.inject, store=0)
            except PermissionError:
                print("Error: Permission denied while starting Scapy sniffer. Are you running as root?")
                sys.exit(1)
            except Exception as e:
                print(f"Error starting Scapy sniffer: {e}")
                sys.exit(1)

    def send(self, packet, is_new_packet=False):
        if platform.system() == "Windows":
            self.w.send(packet, is_new_packet)
        else:
            # For Linux/Scapy
            from scapy.all import send
            send(packet, verbose=False)
