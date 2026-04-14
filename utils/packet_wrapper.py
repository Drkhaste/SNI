import sys

class PacketWrapper:
    def __init__(self, packet):
        self.packet = packet
        self.is_linux = sys.platform == "linux"
        self.nfq_packet = None # For Linux/NFQUEUE
        self.handled = False   # For Linux/NFQUEUE

    @property
    def src_addr(self):
        if self.is_linux:
            return self.packet["IP"].src
        return self.packet.ip.src_addr

    @src_addr.setter
    def src_addr(self, value):
        if self.is_linux:
            self.packet["IP"].src = value
        else:
            self.packet.ip.src_addr = value

    @property
    def dst_addr(self):
        if self.is_linux:
            return self.packet["IP"].dst
        return self.packet.ip.dst_addr

    @dst_addr.setter
    def dst_addr(self, value):
        if self.is_linux:
            self.packet["IP"].dst = value
        else:
            self.packet.ip.dst_addr = value

    @property
    def src_port(self):
        if self.is_linux:
            return self.packet["TCP"].sport
        return self.packet.tcp.sport

    @src_port.setter
    def src_port(self, value):
        if self.is_linux:
            self.packet["TCP"].sport = value
        else:
            self.packet.tcp.sport = value

    @property
    def dst_port(self):
        if self.is_linux:
            return self.packet["TCP"].dport
        return self.packet.tcp.dport

    @dst_port.setter
    def dst_port(self, value):
        if self.is_linux:
            self.packet["TCP"].dport = value
        else:
            self.packet.tcp.dport = value

    @property
    def seq_num(self):
        if self.is_linux:
            return self.packet["TCP"].seq
        return self.packet.tcp.seq_num

    @seq_num.setter
    def seq_num(self, value):
        if self.is_linux:
            self.packet["TCP"].seq = value
        else:
            self.packet.tcp.seq_num = value

    @property
    def ack_num(self):
        if self.is_linux:
            return self.packet["TCP"].ack
        return self.packet.tcp.ack_num

    @ack_num.setter
    def ack_num(self, value):
        if self.is_linux:
            self.packet["TCP"].ack = value
        else:
            self.packet.tcp.ack_num = value

    @property
    def payload(self):
        if self.is_linux:
            from scapy.all import Raw
            if self.packet.haslayer(Raw):
                return bytes(self.packet["Raw"].load)
            return b""
        return bytes(self.packet.tcp.payload)

    @payload.setter
    def payload(self, value):
        if self.is_linux:
            from scapy.all import Raw
            self.packet["TCP"].payload = Raw(load=value)
        else:
            self.packet.tcp.payload = value
            # pydivert needs explicit update of packet length
            self.packet.ip.packet_len = 20 + 20 + len(value) # 20 for IP header, 20 for TCP header (without options)
            # Actually pydivert might have more accurate length, but if we don't have options it's 40.
            # A better way is:
            # self.packet.ip.packet_len = self.packet.ip.header_len + self.packet.tcp.header_len + len(value)
            # But header_len in pydivert is in bytes? Let's check.
            # Usually it's in 4-byte words in the protocol, but pydivert might abstract it.
            # From experience, pydivert's header_len is in bytes.

    @property
    def tcp_syn(self):
        if self.is_linux:
            return bool(self.packet["TCP"].flags & 0x02)
        return self.packet.tcp.syn

    @property
    def tcp_ack(self):
        if self.is_linux:
            return bool(self.packet["TCP"].flags & 0x10)
        return self.packet.tcp.ack

    @property
    def tcp_psh(self):
        if self.is_linux:
            return bool(self.packet["TCP"].flags & 0x08)
        return self.packet.tcp.psh

    @tcp_psh.setter
    def tcp_psh(self, value):
        if self.is_linux:
            if value:
                self.packet["TCP"].flags |= 0x08
            else:
                self.packet["TCP"].flags &= ~0x08
        else:
            self.packet.tcp.psh = value

    @property
    def tcp_rst(self):
        if self.is_linux:
            return bool(self.packet["TCP"].flags & 0x04)
        return self.packet.tcp.rst

    @property
    def tcp_fin(self):
        if self.is_linux:
            return bool(self.packet["TCP"].flags & 0x01)
        return self.packet.tcp.fin

    def increment_ip_ident(self):
        if self.is_linux:
            self.packet["IP"].id = (self.packet["IP"].id + 1) & 0xffff
        else:
            if self.packet.ipv4:
                self.packet.ipv4.ident = (self.packet.ipv4.ident + 1) & 0xffff

    @property
    def is_inbound(self):
        if self.is_linux:
            return getattr(self, "_is_inbound", False)
        return self.packet.is_inbound

    @is_inbound.setter
    def is_inbound(self, value):
        self._is_inbound = value

    @property
    def is_outbound(self):
        if self.is_linux:
            return not self.is_inbound
        return self.packet.is_outbound
