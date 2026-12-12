from django.urls import path
from rest_framework.routers import DefaultRouter

from .views.dhcp import DhcpInterfacesView, DhcpLeasesView, DhcpLeaseView, DhcpNeighborsView, DhcpSettingsView, MacVendorView, PingView
from .views.proxy import ProxyAllowUndoView, ProxyAllowView, ProxyInfoView, ProxyLogsGroupedView, ProxyLogsPurgeView, ProxyLogsView, ProxyRulesView, ProxySettingsView, ProxyTestView
from .views.status import StatusView
from .views import AuditView, GeoDestinationsView, GeoIpsView, WhoisView, BlockedDomainViewSet, QueryLogViewSet, RecordViewSet, Dhcp6ReservationViewSet, DhcpReservationViewSet, StaticHostViewSet, StatsView, ZoneViewSet

router = DefaultRouter()
router.register('zones', ZoneViewSet)
router.register('records', RecordViewSet, basename='record')
router.register('hosts', StaticHostViewSet)
router.register('dhcp/reservations', DhcpReservationViewSet)
router.register('dhcp/reservations6', Dhcp6ReservationViewSet)
router.register('blocked', BlockedDomainViewSet)
router.register('logs', QueryLogViewSet, basename='log')
urlpatterns = [path('dhcp/leases/', DhcpLeasesView.as_view()), path('dhcp/leases/<int:family>/<int:pk>/', DhcpLeaseView.as_view()), path('dhcp/settings/', DhcpSettingsView.as_view()), path('proxy/settings/', ProxySettingsView.as_view()), path('proxy/rules/', ProxyRulesView.as_view()), path('proxy/info/', ProxyInfoView.as_view()), path('proxy/test/', ProxyTestView.as_view()), path('proxy/allow/', ProxyAllowView.as_view()), path('proxy/allow/undo/', ProxyAllowUndoView.as_view()), path('status/', StatusView.as_view()), path('proxy/logs/', ProxyLogsView.as_view()), path('proxy/logs/grouped/', ProxyLogsGroupedView.as_view()), path('proxy/logs/purge/', ProxyLogsPurgeView.as_view()), path('dhcp/interfaces/', DhcpInterfacesView.as_view()), path('dhcp/neighbors/', DhcpNeighborsView.as_view()), path('dhcp/vendor/', MacVendorView.as_view()), path('dhcp/ping/', PingView.as_view()), path('stats/', StatsView.as_view()), path('audit/', AuditView.as_view()), path('geo/ips/', GeoIpsView.as_view()), path('geo/whois/', WhoisView.as_view()), path('geo/destinations/', GeoDestinationsView.as_view()), *router.urls]
