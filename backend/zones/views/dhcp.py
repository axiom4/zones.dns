import ipaddress

from django.db import transaction
from django.http import Http404
from django.utils import timezone
from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import serializers, status
from rest_framework.response import Response
from rest_framework.views import APIView

from .. import netcheck, oui
from ..dhcp import v4 as dhcp, v6 as dhcp6, ra
from ..dhcp.neighbors import host_interfaces, neighbors
from ..dhcp.v6 import duid_mac
from .zone import GRANT, need_grant
from ..models import DataVersion, Dhcp6Lease, DhcpLease, DhcpReservation, Setting
from ..serializers import (
    DhcpInterfaceSerializer,
    DhcpLeaseSerializer,
    DhcpNeighborSerializer,
    DhcpPingRequestSerializer,
    DhcpPingResultSerializer,
    DhcpSettingsSerializer,
    MacVendorSerializer,
)

LIMIT = 1000


def names_by_mac():
    """{mac: host name} from the DHCPv4 reservations and, over them, the newest DHCPv4 leases."""
    names = {}
    for r in DhcpReservation.objects.exclude(hostname='').values('mac', 'hostname'):
        names[r['mac']] = r['hostname']
    for r in DhcpLease.objects.exclude(hostname='').exclude(mac='').order_by('updated').values('mac', 'hostname'):
        names[r['mac']] = r['hostname']
    return names


class DhcpInterfacesView(APIView):
    @extend_schema(responses=DhcpInterfaceSerializer(many=True))
    def get(self, request):
        """The network interfaces of this server, to choose where DHCP answers."""
        return Response(DhcpInterfaceSerializer(host_interfaces(), many=True).data)


class DhcpNeighborsView(APIView):
    @extend_schema(responses=DhcpNeighborSerializer(many=True))
    def get(self, request):
        """The IPv6 hosts on the network that this machine knows (kernel neighbour table, Linux): also the ones that configured themselves with SLAAC and so have no lease. 503 where `ip` is missing or fails."""
        try:
            rows = neighbors(dhcp.dhcp_settings().DHCP_INTERFACE)
        except RuntimeError as e:
            return Response({'detail': str(e)}, status=status.HTTP_503_SERVICE_UNAVAILABLE)
        found, names = oui.lookup_many({r['mac'] for r in rows}), names_by_mac()
        for r in rows:
            r['vendor'], r['hostname'] = oui.label(found[r['mac']]), names.get(r['mac'], '')
        rows.sort(key=lambda r: (r['kind'] == 'link-local', ipaddress.IPv6Address(r['address'])))
        return Response(DhcpNeighborSerializer(rows, many=True).data)


class DhcpLeasesView(APIView):
    @extend_schema(parameters=[OpenApiParameter('q', str, description='Search address, client or host name'), OpenApiParameter('all', bool, description='Include the leases that ended')],
                   responses=DhcpLeaseSerializer(many=True))
    def get(self, request):
        """The addresses and prefixes given out by the DHCP servers (DHCPv4 and DHCPv6), newest first; the ones that ended are listed with all=true."""
        q, now = request.query_params.get('q', '').strip().lower(), timezone.now()
        every = request.query_params.get('all') in ('1', 'true')
        qs4 = DhcpLease.objects.exclude(client__startswith='declined-').exclude(client__startswith='conflict-')
        qs6 = Dhcp6Lease.objects.exclude(duid__startswith='declined')
        if not every:
            qs4, qs6 = qs4.filter(expires__gt=now), qs6.filter(expires__gt=now)
        rows = [{'id': r.id, 'family': 4, 'kind': 'address', 'address': r.ip, 'client': r.mac or r.client, 'mac': r.mac, 'hostname': r.hostname, 'vendor': '', 'expires': r.expires, 'active': r.expires > now}
                for r in qs4]
        rows += [{'id': r.id, 'family': 6, 'kind': 'address' if r.kind in ('na', 'ta') else 'prefix', 'address': r.value, 'client': r.duid, 'mac': r.mac or duid_mac(r.duid), 'hostname': r.hostname, 'vendor': '', 'expires': r.expires, 'active': r.expires > now}
                 for r in qs6]
        found = oui.lookup_many({r['mac'] for r in rows if r['mac']})
        names = names_by_mac()  # a DHCPv6 client has no host name of its own here: the one its MAC gave to DHCPv4
        for r in rows:
            r['vendor'] = oui.label(found[r['mac']]) if r['mac'] else ''
            if r['family'] == 6 and not r['hostname']:
                r['hostname'] = names.get(r['mac'], '')
        if q:
            rows = [r for r in rows if q in f"{r['address']} {r['client']} {r['hostname']}".lower()]
        rows.sort(key=lambda r: r['expires'], reverse=True)
        return Response(DhcpLeaseSerializer(rows[:LIMIT], many=True).data)


class DhcpLeaseView(APIView):
    @extend_schema(responses={204: None})
    def delete(self, request, family, pk):
        """End a lease: the address is free again (the client keeps using it until it renews, then is told it cannot)."""
        model = {4: DhcpLease, 6: Dhcp6Lease}.get(family)
        if model is None:
            raise Http404
        deleted, _ = model.objects.filter(pk=pk).delete()
        if not deleted:
            raise Http404
        return Response(status=status.HTTP_204_NO_CONTENT)


# Settings that send the clients' traffic or time somewhere else (gateway, DNS, routes, boot server, search domains, this host as IPv6 router)
# and who may read the leases by Leasequery: changing them needs a second-factor grant (scope dhcp-change), like WPAD and the proxy (proxy-change)
SENSITIVE = ('DHCP_ROUTER', 'DHCP_DNS', 'DHCP_NTP', 'DHCP_SEARCH', 'DHCP_ROUTES', 'DHCP_BOOT_SERVER', 'DHCP_BOOT_FILE', 'DHCP_SUBNETS',
             'DHCP6_DNS', 'DHCP_RA_ROUTER_LIFETIME', 'DHCP_LEASEQUERY')


class DhcpSettingsView(APIView):
    @staticmethod
    def _serialize(s):
        return {name: getattr(s, name) for name in DhcpSettingsSerializer().fields}

    @extend_schema(responses=DhcpSettingsSerializer)
    def get(self, request):
        """Current DHCPv4, DHCPv6 and Router Advertisement configuration (settings overlaid with GUI changes)."""
        return Response(DhcpSettingsSerializer(self._serialize(dhcp.dhcp_settings())).data)

    @extend_schema(request=DhcpSettingsSerializer, responses=DhcpSettingsSerializer, parameters=[GRANT])
    def patch(self, request):
        """Update DHCPv4, DHCPv6 and Router Advertisement settings and validate them before saving.
        Changing the gateway, DNS, NTP, search domains, routes, boot server or file, subnets, DHCPv6 DNS or the RA router lifetime needs a
        second-factor grant (scope dhcp-change)."""
        ser = DhcpSettingsSerializer(data=request.data, partial=True)
        ser.is_valid(raise_exception=True)
        cur = dhcp.dhcp_settings()
        if any(k in ser.validated_data and ser.validated_data[k] != getattr(cur, k) for k in SENSITIVE) \
                and (denied := need_grant(request, scope='dhcp-change')) is not None:
            return denied
        cand = dhcp.dhcp_settings(overrides=ser.validated_data)
        try:
            try:
                dhcp.leasequery_nets(cand)
            except ValueError as e:
                raise ValueError(f'DHCP settings: DHCP_LEASEQUERY: {e}') from e
            if cand.DHCP:
                dhcp.scopes(cand)
            if cand.DHCP6:
                dhcp6.Config6.from_settings(cand, [])
            if cand.DHCP_RA:
                ra.RaConfig.from_settings(cand, [], False)
        except ValueError as e:
            raise serializers.ValidationError({'detail': str(e)}) from e
        with transaction.atomic():
            for name, val in ser.validated_data.items():
                Setting.objects.update_or_create(
                    key=f'dhcp:{name}',
                    defaults={'value': ('true' if val else 'false') if isinstance(val, bool) else str(val)},
                )
            if ser.validated_data:
                DataVersion.bump()
        return Response(DhcpSettingsSerializer(self._serialize(cand)).data)


class MacVendorView(APIView):
    @extend_schema(parameters=[OpenApiParameter('mac', str, required=True, description='MAC address in any usual notation')], responses=MacVendorSerializer)
    def get(self, request):
        """Who made the network card with this MAC address (looked up in a local table, nothing is sent to the Internet)."""
        mac = request.query_params.get('mac', '')
        return Response(MacVendorSerializer({'mac': mac, **oui.lookup(mac)}).data)


class PingView(APIView):
    @extend_schema(request=DhcpPingRequestSerializer, responses=DhcpPingResultSerializer(many=True))
    def post(self, request):
        """Ping hosts of the local network from this server (one ICMP echo each, up to 64). Public addresses are refused."""
        ser = DhcpPingRequestSerializer(data=request.data)
        ser.is_valid(raise_exception=True)
        return Response(DhcpPingResultSerializer(netcheck.ping_many(ser.validated_data['addresses']), many=True).data)
