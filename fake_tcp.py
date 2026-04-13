import asyncio
import socket
import sys
import threading
import time
import platform

if platform.system() == "Windows":
    from pydivert import Packet
else:
    from scapy.all import IP, TCP

from monitor_connection import MonitorConnection
from injecter import TcpInjector


class FakeInjectiveConnection(MonitorConnection):
    def __init__(self, sock: socket.socket, src_ip, dst_ip,
                 src_port, dst_port, fake_data: bytes, bypass_method: str, peer_sock: socket.socket):
        super().__init__(sock, src_ip, dst_ip, src_port, dst_port)
        self.fake_data = fake_data
        self.sch_fake_sent = False
        self.fake_sent = False
        self.t2a_event = asyncio.Event()
        self.t2a_msg = ""
        self.bypass_method = bypass_method
        self.peer_sock = peer_sock
        self.running_loop = asyncio.get_running_loop()


class FakeTcpInjector(TcpInjector):

    def __init__(self, w_filter: str, connections: dict[tuple, FakeInjectiveConnection]):
        super().__init__(w_filter)
        self.connections = connections

    def fake_send_thread(self, packet, connection: FakeInjectiveConnection):
        time.sleep(0.001)
        with connection.thread_lock:
            if not connection.monitor:
                return

            if platform.system() == "Windows":
                packet.tcp.psh = True
                packet.ip.packet_len = packet.ip.packet_len + len(connection.fake_data)
                packet.tcp.payload = connection.fake_data
                if packet.ipv4:
                    packet.ipv4.ident = (packet.ipv4.ident + 1) & 0xffff
                if connection.bypass_method == "wrong_seq":
                    packet.tcp.seq_num = (connection.syn_seq + 1 - len(packet.tcp.payload)) & 0xffffffff
                    connection.fake_sent = True
                    self.send(packet, True)
                else:
                    sys.exit("not implemented method!")
            else:
                # Scapy implementation
                from scapy.all import IP, TCP, Raw
                # Construct the fake packet based on the original packet
                new_packet = IP(src=packet[IP].src, dst=packet[IP].dst) / \
                             TCP(sport=packet[TCP].sport, dport=packet[TCP].dport, flags="PA")

                if connection.bypass_method == "wrong_seq":
                    # Use a wrong sequence number to bypass DPI
                    new_packet[TCP].seq = (connection.syn_seq + 1 - len(connection.fake_data)) & 0xffffffff
                    new_packet[TCP].ack = packet[TCP].ack
                    new_packet = new_packet / Raw(load=connection.fake_data)

                    connection.fake_sent = True
                    self.send(new_packet)
                else:
                    sys.exit("not implemented method!")

    def on_unexpected_packet(self, packet, connection: FakeInjectiveConnection, info_m: str):
        print(info_m, packet)
        connection.sock.close()
        connection.peer_sock.close()
        connection.monitor = False
        connection.t2a_msg = "unexpected_close"
        connection.running_loop.call_soon_threadsafe(connection.t2a_event.set, )
        if platform.system() == "Windows":
            self.send(packet, False)
        # In Scapy (Linux), we don't 'intercept', so we don't need to 'forward' it.
        # It's already gone through the network stack.

    def on_inbound_packet(self, packet, connection: FakeInjectiveConnection):
        if connection.syn_seq == -1:
            self.on_unexpected_packet(packet, connection, "unexpected inbound packet, no syn sent!")
            return

        if platform.system() == "Windows":
            is_syn_ack = packet.tcp.ack and packet.tcp.syn and (not packet.tcp.rst) and (not packet.tcp.fin) and (len(packet.tcp.payload) == 0)
            seq_num = packet.tcp.seq_num
            ack_num = packet.tcp.ack_num
            is_pure_ack = packet.tcp.ack and (not packet.tcp.syn) and (not packet.tcp.rst) and (not packet.tcp.fin) and (len(packet.tcp.payload) == 0)
        else:
            # Scapy
            is_syn_ack = (packet[TCP].flags & 0x12) == 0x12 and not (packet[TCP].flags & 0x04) and not (packet[TCP].flags & 0x01)
            seq_num = packet[TCP].seq
            ack_num = packet[TCP].ack
            is_pure_ack = (packet[TCP].flags & 0x10) and not (packet[TCP].flags & 0x02) and not (packet[TCP].flags & 0x04) and not (packet[TCP].flags & 0x01) and not packet.haslayer('Raw')

        if is_syn_ack:
            if connection.syn_ack_seq != -1 and connection.syn_ack_seq != seq_num:
                self.on_unexpected_packet(packet, connection,
                                          "unexpected inbound syn-ack packet, seq change! " + str(seq_num) + " " + str(
                                              connection.syn_ack_seq))
                return
            if ack_num != ((connection.syn_seq + 1) & 0xffffffff):
                self.on_unexpected_packet(packet, connection,
                                          "unexpected inbound syn-ack packet, ack not matched! " + str(
                                              ack_num) + " " + str(connection.syn_seq))
                return
            connection.syn_ack_seq = seq_num
            if platform.system() == "Windows":
                self.send(packet, False)
            return

        if is_pure_ack and connection.fake_sent:
            if connection.syn_ack_seq == -1 or ((connection.syn_ack_seq + 1) & 0xffffffff) != seq_num:
                self.on_unexpected_packet(packet, connection,
                                          "unexpected inbound ack packet, seq not matched! " + str(seq_num) + " " + str(
                                              connection.syn_ack_seq))
                return
            if ack_num != ((connection.syn_seq + 1) & 0xffffffff):
                self.on_unexpected_packet(packet, connection,
                                          "unexpected inbound ack packet, ack not matched! " + str(ack_num) + " " + str(
                                              connection.syn_seq))
                return

            connection.monitor = False
            connection.t2a_msg = "fake_data_ack_recv"
            connection.running_loop.call_soon_threadsafe(connection.t2a_event.set, )
            return

        self.on_unexpected_packet(packet, connection, "unexpected inbound packet")
        return

    def on_outbound_packet(self, packet, connection: FakeInjectiveConnection):
        if connection.sch_fake_sent:
            self.on_unexpected_packet(packet, connection, "unexpected outbound packet, recv packet after fake sent!")
            return

        if platform.system() == "Windows":
            is_syn = packet.tcp.syn and (not packet.tcp.ack) and (not packet.tcp.rst) and (not packet.tcp.fin) and (len(packet.tcp.payload) == 0)
            seq_num = packet.tcp.seq_num
            ack_num = packet.tcp.ack_num
            is_pure_ack = packet.tcp.ack and (not packet.tcp.syn) and (not packet.tcp.rst) and (not packet.tcp.fin) and (len(packet.tcp.payload) == 0)
        else:
            # Scapy
            is_syn = (packet[TCP].flags & 0x02) and not (packet[TCP].flags & 0x10) and not (packet[TCP].flags & 0x04) and not (packet[TCP].flags & 0x01)
            seq_num = packet[TCP].seq
            ack_num = packet[TCP].ack
            is_pure_ack = (packet[TCP].flags & 0x10) and not (packet[TCP].flags & 0x02) and not (packet[TCP].flags & 0x04) and not (packet[TCP].flags & 0x01) and not packet.haslayer('Raw')

        if is_syn:
            if ack_num != 0:
                self.on_unexpected_packet(packet, connection, "unexpected outbound syn packet, ack_num is not zero!")
                return
            if connection.syn_seq != -1 and connection.syn_seq != seq_num:
                self.on_unexpected_packet(packet, connection, "unexpected outbound syn packet, seq not matched! " + str(
                    seq_num) + " " + str(connection.syn_seq))
                return
            connection.syn_seq = seq_num
            if platform.system() == "Windows":
                self.send(packet, False)
            return

        if is_pure_ack:
            if connection.syn_seq == -1 or ((connection.syn_seq + 1) & 0xffffffff) != seq_num:
                self.on_unexpected_packet(packet, connection,
                                          "unexpected outbound ack packet, seq not matched! " + str(
                                              seq_num) + " " + str(
                                              connection.syn_seq))
                return
            if connection.syn_ack_seq == -1 or ack_num != ((connection.syn_ack_seq + 1) & 0xffffffff):
                self.on_unexpected_packet(packet, connection,
                                          "unexpected outbound ack packet, ack not matched! " + str(
                                              ack_num) + " " + str(
                                              connection.syn_ack_seq))
                return

            if platform.system() == "Windows":
                self.send(packet, False)
            connection.sch_fake_sent = True
            threading.Thread(target=self.fake_send_thread, args=(packet, connection), daemon=True).start()
            return

        self.on_unexpected_packet(packet, connection, "unexpected outbound packet")
        return

    def inject(self, packet):
        if platform.system() == "Windows":
            if packet.is_inbound:
                src_addr, dst_addr = packet.ip.src_addr, packet.ip.dst_addr
                src_port, dst_port = packet.tcp.src_port, packet.tcp.dst_port
                is_inbound = True
            else:
                src_addr, dst_addr = packet.ip.src_addr, packet.ip.dst_addr
                src_port, dst_port = packet.tcp.src_port, packet.tcp.dst_port
                is_inbound = False
        else:
            # Scapy
            from scapy.all import IP, TCP
            if not packet.haslayer(IP) or not packet.haslayer(TCP):
                return
            src_addr, dst_addr = packet[IP].src, packet[IP].dst
            src_port, dst_port = packet[TCP].sport, packet[TCP].dport
            # Determine direction based on CONNECT_IP
            # In main.py, CONNECT_IP is the remote server.
            # So if src_addr == CONNECT_IP, it's inbound.
            # We don't have CONNECT_IP here directly, but we have connection info.
            is_inbound = None # Will determine via connection lookup

        if platform.system() == "Windows":
            if is_inbound:
                c_id = (dst_addr, dst_port, src_addr, src_port)
            else:
                c_id = (src_addr, src_port, dst_addr, dst_port)

            try:
                connection = self.connections[c_id]
            except KeyError:
                self.send(packet, False)
            else:
                with connection.thread_lock:
                    if not connection.monitor:
                        self.send(packet, False)
                        return
                    if is_inbound:
                        self.on_inbound_packet(packet, connection)
                    else:
                        self.on_outbound_packet(packet, connection)
        else:
            # Scapy (Linux)
            # Try both directions
            outbound_id = (src_addr, src_port, dst_addr, dst_port)
            inbound_id = (dst_addr, dst_port, src_addr, src_port)

            if outbound_id in self.connections:
                connection = self.connections[outbound_id]
                with connection.thread_lock:
                    if connection.monitor:
                        self.on_outbound_packet(packet, connection)
            elif inbound_id in self.connections:
                connection = self.connections[inbound_id]
                with connection.thread_lock:
                    if connection.monitor:
                        self.on_inbound_packet(packet, connection)
