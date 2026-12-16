import signal
import time
from datetime import timedelta

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import close_old_connections
from django.utils import timezone

from zones.stats import partitions, rollup
from zones.models import ProxyLog, QueryLog
from zones.dnsd import ddr
from zones.dnsd.resolver import Resolver
from dnslib.server import DNSServer

from zones.stats.logwriter import LogWriter
from zones.dnsd.dnsserver import Handler, PooledTCPServer, PooledUDPServer, logger
from zones.logfmt import stamp_output
from zones import heartbeat


class Command(BaseCommand):
    help = 'Run the DNS daemon: internal zones from DB, everything else forwarded upstream.'

    def add_arguments(self, p):
        p.add_argument('--address', default='127.0.0.1')
        p.add_argument('--port', type=int, default=5353)  # 53 needs root
        p.add_argument('--upstream', default=settings.UPSTREAM_DNS, help='one or more resolvers, comma separated, tried in order')

    def housekeeping(self):
        """The hourly clean-up. Nothing here may end the process: the servers run on daemon threads, so an error (the database away for a
        moment) would stop the DNS service."""
        close_old_connections()  # this thread sleeps for an hour: do not reuse a connection the database has closed meanwhile
        try:
            partitions.maintain()  # MySQL partitioned log: drops old days instantly, creates the next ones
        except Exception as e:
            self.stderr.write(f'Log partitions: {e}')
        try:
            cutoff = timezone.now() - timedelta(days=settings.QUERY_LOG_DAYS)
            rollup.delete_chunked(QueryLog.objects.filter(time__lt=cutoff))
            rollup.purge(cutoff)
            rollup.delete_chunked(ProxyLog.objects.filter(time__lt=cutoff))
        except Exception as e:
            self.stderr.write(f'Log purge: {e} (retried in an hour)')

    def handle(self, *a, address, port, upstream, **o):
        stamp_output(self)
        try:
            ddr.parse(settings.DNS_DDR)  # checked by the resolver on every query: a bad value would leave every query unanswered
        except ValueError as e:
            raise CommandError(e) from e
        if settings.REDIS_URL:
            from django.core.cache import cache
            from zones import redis_pool
            try:
                cache.get('warmup')  # creates the pool
                redis_pool.warm(min(settings.REDIS_POOL_SIZE, 4))  # a few connections ready from the first query
            except Exception as e:
                self.stderr.write(f'Redis is not reachable ({e}): continuing without it until it answers')
        writer = LogWriter(settings.DNS_LOG_FLUSH, settings.DNS_LOG_QUEUE) if settings.DNS_LOG_FLUSH > 0 else None
        if writer:
            writer.start()
        r = Resolver(upstream, log=writer)
        for cls in (PooledUDPServer, PooledTCPServer):
            cls.workers = settings.DNS_WORKERS
        servers = [DNSServer(r, port=port, address=address, tcp=t, logger=logger(), handler=Handler, server=PooledTCPServer if t else PooledUDPServer) for t in (False, True)]
        try:
            for s in servers:
                s.server.warm(min(settings.DNS_WORKERS, 4))  # a few database connections ready from the first query
        except Exception as e:
            self.stderr.write(f'Database is not reachable yet ({e}): connections are opened as queries arrive')
        for s in servers:
            s.start_thread()
        heartbeat.start('dns')  # the GUI's status line and top-bar LED
        self.stdout.write(f'DNS on {address}:{port} (udp+tcp), upstream {upstream}')
        def stop(*_):
            raise KeyboardInterrupt
        signal.signal(signal.SIGTERM, stop)  # supervisor / systemd stop: leave like Ctrl-C, saving the log rows still waiting
        try:
            while True:
                self.housekeeping()
                time.sleep(3600)
        except KeyboardInterrupt:
            for s in servers:
                s.stop()
            if writer:
                writer.stop()  # saves the rows still waiting
                if writer.dropped:
                    self.stderr.write(f'{writer.dropped} log rows were dropped (queue full)')
