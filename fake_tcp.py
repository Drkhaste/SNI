import asyncio
import socket
import sys
import threading
import time

from utils.packet_wrapper import PacketWrapper
from monitor_connection import MonitorConnection
from injecter import get_tcp_injector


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


class FakeTcpInjector:

    def __init__(self, w_filter: str, connections: dict[tuple, FakeInjectiveConnection], interface_ip: str = None):
        self.injector = get_tcp_injector(w_filter, interface_ip)
        self.injector.inject = self.inject
        self.connections = connections

    def run(self):
        self.injector.run()

    def fake_send_thread(self, wrapped_packet: PacketWrapper, connection: FakeInjectiveConnection):
        time.sleep(0.001)
        with connection.thread_lock:
            if not connection.monitor:
                return

            wrapped_packet.tcp_psh = True
            wrapped_packet.payload = connection.fake_data
            wrapped_packet.increment_ip_ident()

            if connection.bypass_method == "wrong_seq":
                wrapped_packet.seq_num = (connection.syn_seq + 1 - len(wrapped_packet.payload)) & 0xffffffff
                connection.fake_sent = True
                self.injector.send(wrapped_packet, True)
            else:
                sys.exit("not implemented method!")

    def on_unexpected_packet(self, wrapped_packet: PacketWrapper, connection: FakeInjectiveConnection, info_m: str):
        print(info_m, wrapped_packet.packet)
        connection.sock.close()
        connection.peer_sock.close()
        connection.monitor = False
        connection.t2a_msg = "unexpected_close"
        connection.running_loop.call_soon_threadsafe(connection.t2a_event.set, )
        self.injector.send(wrapped_packet, False)

    def on_inbound_packet(self, wrapped_packet: PacketWrapper, connection: FakeInjectiveConnection):
        if connection.syn_seq == -1:
            self.on_unexpected_packet(wrapped_packet, connection, "unexpected inbound packet, no syn sent!")
            return
        if wrapped_packet.tcp_ack and wrapped_packet.tcp_syn and (not wrapped_packet.tcp_rst) and (not wrapped_packet.tcp_fin) and (
                len(wrapped_packet.payload) == 0):
            seq_num = wrapped_packet.seq_num
            ack_num = wrapped_packet.ack_num
            if connection.syn_ack_seq != -1 and connection.syn_ack_seq != seq_num:
                self.on_unexpected_packet(wrapped_packet, connection,
                                          "unexpected inbound syn-ack packet, seq change! " + str(seq_num) + " " + str(
                                              connection.syn_ack_seq))
                return
            if ack_num != ((connection.syn_seq + 1) & 0xffffffff):
                self.on_unexpected_packet(wrapped_packet, connection,
                                          "unexpected inbound syn-ack packet, ack not matched! " + str(
                                              ack_num) + " " + str(connection.syn_seq))
                return
            connection.syn_ack_seq = seq_num
            self.injector.send(wrapped_packet, False)
            return
        if wrapped_packet.tcp_ack and (not wrapped_packet.tcp_syn) and (not wrapped_packet.tcp_rst) and (
                not wrapped_packet.tcp_fin) and (len(wrapped_packet.payload) == 0) and connection.fake_sent:
            seq_num = wrapped_packet.seq_num
            ack_num = wrapped_packet.ack_num
            if connection.syn_ack_seq == -1 or ((connection.syn_ack_seq + 1) & 0xffffffff) != seq_num:
                self.on_unexpected_packet(wrapped_packet, connection,
                                          "unexpected inbound ack packet, seq not matched! " + str(seq_num) + " " + str(
                                              connection.syn_ack_seq))
                return
            if ack_num != ((connection.syn_seq + 1) & 0xffffffff):
                self.on_unexpected_packet(wrapped_packet, connection,
                                          "unexpected inbound ack packet, ack not matched! " + str(ack_num) + " " + str(
                                              connection.syn_seq))
                return

            connection.monitor = False
            connection.t2a_msg = "fake_data_ack_recv"
            connection.running_loop.call_soon_threadsafe(connection.t2a_event.set, )
            return
        self.on_unexpected_packet(wrapped_packet, connection, "unexpected inbound packet")
        return

    def on_outbound_packet(self, wrapped_packet: PacketWrapper, connection: FakeInjectiveConnection):
        if connection.sch_fake_sent:
            self.on_unexpected_packet(wrapped_packet, connection, "unexpected outbound packet, recv packet after fake sent!")
            return
        if wrapped_packet.tcp_syn and (not wrapped_packet.tcp_ack) and (not wrapped_packet.tcp_rst) and (not wrapped_packet.tcp_fin) and (
                len(wrapped_packet.payload) == 0):
            seq_num = wrapped_packet.seq_num
            ack_num = wrapped_packet.ack_num
            if ack_num != 0:
                self.on_unexpected_packet(wrapped_packet, connection, "unexpected outbound syn packet, ack_num is not zero!")
                return
            if connection.syn_seq != -1 and connection.syn_seq != seq_num:
                self.on_unexpected_packet(wrapped_packet, connection, "unexpected outbound syn packet, seq not matched! " + str(
                    seq_num) + " " + str(connection.syn_seq))
                return
            connection.syn_seq = seq_num
            self.injector.send(wrapped_packet, False)
            return
        if wrapped_packet.tcp_ack and (not wrapped_packet.tcp_syn) and (not wrapped_packet.tcp_rst) and (not wrapped_packet.tcp_fin) and (
                len(wrapped_packet.payload) == 0):
            seq_num = wrapped_packet.seq_num
            ack_num = wrapped_packet.ack_num
            if connection.syn_seq == -1 or ((connection.syn_seq + 1) & 0xffffffff) != seq_num:
                self.on_unexpected_packet(wrapped_packet, connection,
                                          "unexpected outbound ack packet, seq not matched! " + str(
                                              seq_num) + " " + str(
                                              connection.syn_seq))
                return
            if connection.syn_ack_seq == -1 or ack_num != ((connection.syn_ack_seq + 1) & 0xffffffff):
                self.on_unexpected_packet(wrapped_packet, connection,
                                          "unexpected outbound ack packet, ack not matched! " + str(
                                              ack_num) + " " + str(
                                              connection.syn_ack_seq))
                return

            self.injector.send(wrapped_packet, False)
            connection.sch_fake_sent = True
            threading.Thread(target=self.fake_send_thread, args=(wrapped_packet, connection), daemon=True).start()
            return
        self.on_unexpected_packet(wrapped_packet, connection, "unexpected outbound packet")
        return

    def inject(self, wrapped_packet: PacketWrapper):
        if wrapped_packet.is_inbound:
            c_id = (wrapped_packet.dst_addr, wrapped_packet.dst_port, wrapped_packet.src_addr, wrapped_packet.src_port)
            try:
                connection = self.connections[c_id]
            except KeyError:
                self.injector.send(wrapped_packet, False)
            else:
                with connection.thread_lock:
                    if not connection.monitor:
                        self.injector.send(wrapped_packet, False)
                        return
                    self.on_inbound_packet(wrapped_packet, connection)
        elif wrapped_packet.is_outbound:
            c_id = (wrapped_packet.src_addr, wrapped_packet.src_port, wrapped_packet.dst_addr, wrapped_packet.dst_port)
            try:
                connection = self.connections[c_id]
            except KeyError:
                self.injector.send(wrapped_packet, False)
            else:
                with connection.thread_lock:
                    if not connection.monitor:
                        self.injector.send(wrapped_packet, False)
                        return
                    self.on_outbound_packet(wrapped_packet, connection)
        else:
            sys.exit("impossible direction!")
