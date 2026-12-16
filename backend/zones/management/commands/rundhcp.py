import ipaddress
import os
import select
import socket
import struct
import sys
import threading
import time

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import DatabaseError, close_old_connections, connections

from zones.dhcp import ra
from zones.dhcp.v4 import DHCP_SETTING_SPEC, Server, dhcp_settings, interfaces, l2_frame, scopes
from zones.models import DataVersion
from zones.dhcp.v6 import Config6, Server6
from zones.logfmt import stamp_output
from zones import heartbeat


def mac_of(interface):
    with open(f'/sys/class/net/{interface}/address') as f:
        return bytes.fromhex(f.read().strip().replace(':', ''))


class Command(BaseCommand):
    help = ('Run the DHCPv4 server (settings DHCP_*) and, as set in the GUI, the DHCPv6 server (DHCP6) and the Router Advertisements (DHCP_RA). '
            'Needs the right to bind UDP ports 67 and 547 (root, or CAP_NET_BIND_SERVICE), CAP_NET_RAW for DHCP_RA and DHCP_UNICAST. Only one DHCP server may run on a network.')

    def add_arguments(self, p):  # for tests on the loopback interface: other ports and one address
        p.add_argument('--address', default='', help='bind to this address only (default: all)')
        p.add_argument('--address6', default='', help='the same for DHCPv6 (an IPv6 address)')
        p.add_argument('--port', type=int, default=67)
        p.add_argument('--client-port', type=int, default=68)
        p.add_argument('--port6', type=int, default=547)
        p.add_argument('--client-port6', type=int, default=546)

    def handle(self, *a, address, address6, port, client_port, port6, client_port6, **o):
        stamp_output(self)
        heartbeat.start('dhcp')  # from the start: a process waiting for DHCP to be turned on is running too
        s = dhcp_settings(settings)
        if not s.DHCP:
            self.stdout.write('DHCP is off: waiting until it is turned on in the GUI (DHCP > Settings; turn off the DHCP server of your router first).')
            self.stdout.flush()
            while not s.DHCP:
                time.sleep(2)
                close_old_connections()
                s = dhcp_settings(settings)
        self.snap, self.seen = self.snapshot(s), DataVersion.version()
        self.opt = dict(address=address, address6=address6, port=port, client_port=client_port, port6=port6, client_port6=client_port6)
        try:
            cfgs = scopes(s)
            cfg = cfgs[0]
            cfg6 = Config6.from_settings(s, cfg.search) if s.DHCP6 else None
            racfg = ra.RaConfig.from_settings(s, cfg.search, bool(cfg6 and cfg6.stateful)) if s.DHCP_RA else None
        except ValueError as e:
            raise CommandError(e) from e
        if (s.DHCP6 or s.DHCP_RA or s.DHCP_UNICAST) and not s.DHCP_INTERFACE:
            raise CommandError('DHCP6, DHCP_RA and DHCP_UNICAST need DHCP_INTERFACE (the interface they work on).')
        ifaces = interfaces(s.DHCP_INTERFACE)  # DHCPv6 and RA work on these, the ones of the first network
        wanted = list(dict.fromkeys(i for c in cfgs for i in c.interfaces))
        if wanted and not hasattr(socket, 'SO_BINDTODEVICE'):
            self.stderr.write('DHCP_INTERFACE: binding DHCPv4 to an interface needs Linux, listening on all of them.')
            wanted = []
        self.unicast, self.socks, self.missing = s.DHCP_UNICAST, {}, set()  # socks: interface ('' = all) -> (socket, interface index, L2 sender)
        try:
            self.sync_sockets(wanted or [''])
        except OSError as e:
            raise CommandError(f'Cannot bind UDP port {port} ({e}): run as root or give the program CAP_NET_BIND_SERVICE, and stop any other DHCP server on this host.') from e
        if cfg6:
            threading.Thread(target=self.loop6, args=(Server6(cfg6), ifaces), daemon=True, name='dhcp6').start()
        if racfg:
            for iface in ifaces:
                threading.Thread(target=self.loop_ra, args=(racfg, iface), daemon=True, name=f'ra-{iface}').start()
        server = Server(cfgs)
        self.stdout.write(f'DHCP on {", ".join(str(c.network) for c in cfgs)}: {cfg.first}-{cfg.last}, server {cfg.server}, lease {cfg.lease}s, {len(cfg.reservations)} reservation(s)'
                          + (', DNR announced' if cfg.dnr else '') + (', ping probe' if server.probe else '') + (', unicast to the client' if self.unicast else '')
                          + (f', DHCPv6 ({"stateful" if cfg6.stateful else "stateless"})' if cfg6 else '') + (', Router Advertisements' if racfg else ''))
        for c in cfgs:
            if c.interfaces:
                self.stdout.write(f'DHCP on {", ".join(c.interfaces)}: {c.network}, {c.first}-{c.last}, server {c.server}')
        cleaned = time.monotonic()
        while True:
            try:
                self.sync_sockets(wanted or [''])  # libvirt removes and creates its bridges: a socket bound to the old one is deaf
            except OSError as e:
                self.stderr.write(f'DHCP: cannot open a socket: {e}')
            by_sock = {v[0]: (name, v[2]) for name, v in self.socks.items()}
            ready = select.select(list(by_sock), [], [], 2)[0]
            close_old_connections()
            try:
                self.reload_if_changed()
            except DatabaseError as e:
                self.stderr.write(f'DHCP: cannot check the settings: {e!r}')
            if time.monotonic() - cleaned >= 3600:  # every hour, busy or not
                cleaned = time.monotonic()
                try:
                    server.cleanup()  # forget the leases that ended long ago
                    if cfg6:
                        Server6.cleanup()
                except Exception as e:
                    self.stderr.write(f'DHCP: lease clean-up failed: {e!r}')
            for sock in ready:
                iface, l2 = by_sock[sock]
                peer = ('?',)
                try:
                    data, peer = sock.recvfrom(1500)
                    out = server.handle(data, iface)
                except Exception as e:  # one bad packet or a database hiccup must not stop the server
                    self.stderr.write(f'DHCP: {e!r} (from {peer[0]})')
                    continue
                if out:
                    self.send(sock, l2, ipaddress.IPv4Address(out.data[240:].partition(b'\x36\x04')[2][:4] or cfg.server.packed), out)

    def sync_sockets(self, names):
        """One socket per interface, opened again when the interface is recreated; a missing one is waited for, the others keep working."""
        for name in names:
            try:
                index = socket.if_nametoindex(name) if name else 0
            except OSError:
                index = None
            have = self.socks.get(name)
            if have and have[1] == index:
                continue
            if have:
                del self.socks[name]
                have[0].close()
            if index is None:
                if name not in self.missing:
                    self.missing.add(name)
                    self.stderr.write(f'DHCP: no interface {name}, waiting for it')
                continue
            self.socks[name] = self.open_socket(name, index)
            self.missing.discard(name)

    def open_socket(self, name, index):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            if name:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, name.encode())
            sock.bind((self.opt['address'], self.opt['port']))
            return sock, index, self.l2_sender(name) if self.unicast and name else None
        except BaseException:
            sock.close()
            raise

    @staticmethod
    def snapshot(s):
        return {name: getattr(s, name) for name, _ in DHCP_SETTING_SPEC}

    def reload_if_changed(self):
        """Settings saved in the GUI apply at once: when they differ from the running ones and are valid, the process starts again with them
        (sockets, interface, DHCPv6 and RA threads all depend on them; clients retry the packets of that second). Reservations do not need this: Server reloads them itself."""
        ver = DataVersion.version()
        if ver == self.seen:
            return
        self.seen = ver
        new = dhcp_settings(settings)
        if self.snapshot(new) == self.snap:
            return
        if not new.DHCP:
            self.stdout.write('DHCP switched off in the settings: stopping.')
            raise SystemExit(0)
        try:
            cfg = scopes(new)[0]
            cfg6 = Config6.from_settings(new, cfg.search) if new.DHCP6 else None
            if new.DHCP_RA:
                ra.RaConfig.from_settings(new, cfg.search, bool(cfg6 and cfg6.stateful))
            if (new.DHCP6 or new.DHCP_RA or new.DHCP_UNICAST) and not new.DHCP_INTERFACE:
                raise ValueError('DHCP6, DHCP_RA and DHCP_UNICAST need DHCP_INTERFACE')
        except ValueError as e:
            self.stderr.write(f'DHCP: new settings not applied, still running the old ones: {e}')
            return
        self.stdout.write('DHCP settings changed: restarting with them.')
        self.stdout.flush()
        connections.close_all()
        os.execv(sys.executable, [sys.executable] + sys.argv)  # sockets are not inherited: the new process binds them again

    def send(self, sock, l2, server_ip, out):
        data, ip, port, hw = out
        if hw and l2:  # RFC 2131 4.1: no address yet, no broadcast flag: straight to the hardware address
            try:
                l2.send(l2_frame(l2.mac, hw, server_ip, ipaddress.IPv4Address(data[16:20]), self.opt['port'], self.opt['client_port'], data))
                return
            except OSError as e:
                self.stderr.write(f'DHCP: direct reply failed ({e}), broadcasting')
        try:
            sock.sendto(data, (ip, self.opt['client_port'] if port == 68 else port))
        except OSError as e:
            self.stderr.write(f'DHCP: cannot send to {ip}: {e}')

    def l2_sender(self, iface):
        if not hasattr(socket, 'AF_PACKET'):
            raise CommandError('DHCP_UNICAST needs Linux.')
        raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
        raw.bind((iface, 0x0800))
        return type('L2', (), {'mac': mac_of(iface), 'send': staticmethod(raw.send)})()

    def loop6(self, v6, ifaces):
        try:
            sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if not self.opt['address6']:  # a test on the loopback binds one address and joins no group
                for iface in ifaces:
                    index = socket.if_nametoindex(iface)
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, socket.inet_pton(socket.AF_INET6, 'ff02::1:2') + struct.pack('@I', index))
            sock.bind((self.opt['address6'] or '::', self.opt['port6']))
        except OSError as e:
            self.stderr.write(f'DHCPv6 not started: {e}')
            return
        while True:
            try:
                data, peer = sock.recvfrom(4096)
                close_old_connections()
                out = v6.handle(data, peer_ip=peer[0])
                if out:
                    sock.sendto(out, (peer[0], self.opt['client_port6'] if data[0] != 12 else self.opt['port6'], 0, peer[3]))  # a relay agent listens on 547
            except Exception as e:
                self.stderr.write(f'DHCPv6: {e!r}')
                time.sleep(0.1)

    def loop_ra(self, cfg, iface):
        try:
            sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
            index = socket.if_nametoindex(iface)
            for opt in (socket.IPV6_MULTICAST_HOPS, socket.IPV6_UNICAST_HOPS):
                sock.setsockopt(socket.IPPROTO_IPV6, opt, 255)  # RFC 4861: hosts discard anything with another hop limit
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
            block = [0xffffffff] * 8
            block[ra.RS // 32] &= ~(1 << (ra.RS % 32))  # ICMP6_FILTER: only Router Solicitations come in
            sock.setsockopt(socket.IPPROTO_ICMPV6, 1, struct.pack('8I', *block))
            msg = ra.build(cfg, mac_of(iface))
        except OSError as e:
            self.stderr.write(f'Router Advertisements not started: {e}')
            return
        last, pending_rs = 0, False
        while True:
            try:
                now = time.monotonic()
                if now - last >= cfg.interval or (pending_rs and now - last >= 3):
                    sock.sendto(msg, ('ff02::1', 0, 0, index))
                    last, pending_rs = now, False
                wait = max(0.1, (3 if pending_rs else cfg.interval) - (time.monotonic() - last))
                ready, _, _ = select.select([sock], [], [], wait)
                if ready:
                    pkt, _ = sock.recvfrom(1500)  # a Router Solicitation: answer soon, but not more often than every 3 seconds (RFC 4861 6.2.6)
                    if len(pkt) >= 8 and pkt[1] == 0:
                        pending_rs = True
            except OSError as e:
                self.stderr.write(f'Router Advertisements: {e!r}')
                time.sleep(1)
