"""Network interface population, capture interface discovery, and interface refresh logic."""

import logging
import sys
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from session_sniffer.capture.arp import is_valid_unicast_mac
from session_sniffer.capture.pcap import can_open_pcap_device
from session_sniffer.capture.utils.check_capture_filters import check_broadcast_multicast_support
from session_sniffer.capture.utils.npcap_checker import ensure_npcap_adapter_bound, is_npcap_adapter_bound, reset_npcap_binding_repair_attempts
from session_sniffer.networking.adapters_info import get_adapters_info
from session_sniffer.networking.bridge_ics import get_adapter_classification
from session_sniffer.networking.interface import (
    INTERFACE_TYPE_BRIDGED,
    INTERFACE_TYPE_INTERFACE,
    INTERFACE_TYPE_SHARED,
    INTERFACE_TYPE_SHARING,
    AllInterfaces,
    Interface,
    InterfaceIdentity,
    InterfaceTraffic,
    NeighbourEntry,
    SelectedInterfaceRow,
)
from session_sniffer.networking.manuf_lookup import MacLookup
from session_sniffer.networking.utils import is_mac_address, is_valid_private_ipv4
from session_sniffer.settings import Settings

if TYPE_CHECKING:
    from session_sniffer.networking.adapter_types import AdapterData

logger = logging.getLogger(__name__)

EXCLUDED_CAPTURE_NETWORK_INTERFACES = {
    'Adapter for loopback traffic capture',
    'Event Tracing for Windows (ETW) reader',
}


def populate_network_interfaces_info() -> None:
    """Populate the AllInterfaces collection with network interface details."""
    adapters = list(get_adapters_info())

    if not adapters:
        AllInterfaces.clear()
        return

    classification = get_adapter_classification()
    built_interfaces: list[Interface] = []

    for adapter in adapters:
        classification_value = classification.get(adapter.identity.adapter_guid) if adapter.identity.adapter_guid is not None else None
        if classification_value == 'bridged':
            interface_type = INTERFACE_TYPE_BRIDGED
        elif classification_value == 'shared':
            interface_type = INTERFACE_TYPE_SHARED
        elif classification_value == 'sharing':
            interface_type = INTERFACE_TYPE_SHARING
        else:
            interface_type = INTERFACE_TYPE_INTERFACE

        interface = Interface(
            identity=InterfaceIdentity(
                index=adapter.identity.interface_index,
                name=adapter.identity.friendly_name,
                description=adapter.identity.description,
                mac_address=adapter.identity.mac_address,
                device_name=None,
                vendor_name=(
                    MacLookup.get_vendor_name(adapter.identity.mac_address)
                    if adapter.identity.mac_address is not None and is_mac_address(adapter.identity.mac_address)
                    else None
                ),
                adapter_guid=adapter.identity.adapter_guid,
            ),
            traffic=InterfaceTraffic(
                packets_sent=adapter.traffic.packets_sent,
                packets_recv=adapter.traffic.packets_recv,
                transmit_link_speed=adapter.traffic.transmit_link_speed,
                receive_link_speed=adapter.traffic.receive_link_speed,
            ),
            ip_enabled=adapter.status.ip_enabled,
            state=adapter.status.operational_status,
            media_connect_state=adapter.status.media_connect_state,
            interface_type=interface_type,
            ip_addresses=adapter.ipv4_addresses,
            gateway_addresses=adapter.gateway_addresses,
        )

        for neighbor_ip, neighbor_mac in adapter.neighbors:
            if neighbor_ip is None or not neighbor_ip or not is_valid_unicast_mac(neighbor_mac) or not is_valid_private_ipv4(neighbor_ip):
                continue

            vendor_name = MacLookup.get_vendor_name(neighbor_mac)
            interface.add_neighbour_entry(
                NeighbourEntry(
                    ip_address=neighbor_ip,
                    mac_address=neighbor_mac,
                    vendor_name=vendor_name,
                ),
            )
        built_interfaces.append(interface)

    AllInterfaces.replace_all(built_interfaces)


def get_filtered_capture_interfaces() -> list[tuple[str, str]]:
    r"""Build the list of capture-capable interfaces from OS network data.

    Returns:
        A list of `(device_name, friendly_name)` tuples where `device_name` is
        the capture device identifier and `friendly_name` is the display adapter name.
    """
    result: list[tuple[str, str]] = []
    for interface in AllInterfaces.iterate():
        if sys.platform != 'win32':
            if interface.identity.name not in ('lo', 'lo0') and interface.identity.name not in EXCLUDED_CAPTURE_NETWORK_INTERFACES:
                result.append((interface.identity.name, interface.identity.name))
            continue

        if interface.identity.adapter_guid is None:
            continue
        # Strip enclosing braces if present, then rebuild to normalise form.
        clean_guid = interface.identity.adapter_guid.strip('{}')
        device_name = f'\\Device\\NPF_{{{clean_guid}}}'
        if interface.identity.name not in EXCLUDED_CAPTURE_NETWORK_INTERFACES:
            result.append((device_name, interface.identity.name))
    return result


def refresh_available_interfaces() -> list[Interface]:
    """Re-query the OS for network adapters and return capture-capable interfaces.

    Atomically replaces the AllInterfaces registry from the network adapter APIs,
    then populates device names.

    Returns:
        The updated list of capture-capable Interface objects.
    """
    try:
        populate_network_interfaces_info()
    except OSError as e:
        AllInterfaces.clear()
        logger.warning('Failed to refresh network interfaces: %s', e)
        return []

    available: list[Interface] = []
    for device_name, friendly_name in get_filtered_capture_interfaces():
        interface = AllInterfaces.get_interface_by_name(friendly_name)
        if interface is None:
            continue
        interface.identity.device_name = device_name
        available.append(interface)

    return available


@dataclass(frozen=True, kw_only=True, slots=True)
class CaptureStartPreparation:
    """Result of pre-flight adapter validation and Npcap binding repair before starting capture."""

    status: Literal['ready', 'npcap_unbound', 'adapter_unavailable']
    matching_adapter: AdapterData | None = None
    probed_filters: tuple[bool, bool] | None = None


def sync_recovered_adapter_identity(current_selected: SelectedInterfaceRow, matching_adapter: AdapterData) -> None:
    """Sync friendly name and MAC address when an active capture adapter reconnects or changes IP."""
    if friendly_name := matching_adapter.identity.friendly_name:
        AllInterfaces.rename_interface(current_selected.name, friendly_name)
        current_selected.interface.identity.name = Settings.capture_interface_name = friendly_name
    if bool(mac_address := matching_adapter.identity.mac_address):
        current_selected.interface.identity.mac_address = Settings.capture_mac_address = mac_address


def try_recover_lost_adapter(
    current_selected: SelectedInterfaceRow,
    adapter_guid: str,
    attempt: int,
    max_attempts: int,
) -> tuple[str, list[str]] | None:
    """Check whether the lost adapter is back online and ready for live capture, returning `(target_ip, ipv4_addresses)` if ready."""
    matching_adapter = next((adapter for adapter in get_adapters_info() if adapter.identity.adapter_guid == adapter_guid), None)
    if matching_adapter is None:
        logger.debug(
            'Capture adapter "%s" (GUID: %s) temporarily absent — waiting to recover (attempt %d/%d).',
            current_selected.name, adapter_guid, attempt, max_attempts,
        )
        return None
    if not matching_adapter.ipv4_addresses:
        logger.debug(
            'Capture adapter "%s" present but waiting for IPv4 assignment (attempt %d/%d).',
            matching_adapter.identity.friendly_name, attempt, max_attempts,
        )
        return None
    pcap_device_name = current_selected.device_name or current_selected.name
    if matching_adapter.status.operational_status != 1 or not can_open_pcap_device(pcap_device_name):
        logger.debug(
            'Capture adapter "%s" present in OS but pcap handle not yet ready (attempt %d/%d).',
            matching_adapter.identity.friendly_name, attempt, max_attempts,
        )
        return None

    sync_recovered_adapter_identity(current_selected, matching_adapter)
    target_ip = current_selected.ip_address if current_selected.ip_address in matching_adapter.ipv4_addresses else matching_adapter.ipv4_addresses[0]
    return target_ip, matching_adapter.ipv4_addresses


def prepare_capture_start(
    selected_interface: SelectedInterfaceRow,
    *,
    broadcast_support: bool,
    multicast_support: bool,
) -> CaptureStartPreparation:
    """Validate the target capture adapter and attempt Npcap binding repair before starting capture."""
    reset_npcap_binding_repair_attempts()
    adapter_guid = selected_interface.interface.identity.adapter_guid
    pcap_device_name = selected_interface.device_name or selected_interface.name
    matching_adapter: AdapterData | None = None
    was_unbound: bool = False

    if adapter_guid is not None:
        matching_adapter = next((adapter for adapter in get_adapters_info() if adapter.identity.adapter_guid == adapter_guid), None)
        if matching_adapter is None or matching_adapter.status.operational_status != 1 or not matching_adapter.ipv4_addresses:
            return CaptureStartPreparation(status='adapter_unavailable')
        if sys.platform == 'win32' and selected_interface.device_name is not None and selected_interface.device_name:
            was_unbound = not is_npcap_adapter_bound(adapter_guid)
            ensure_npcap_adapter_bound(selected_interface.device_name)
            if not is_npcap_adapter_bound(adapter_guid):
                return CaptureStartPreparation(status='npcap_unbound')

    if not can_open_pcap_device(pcap_device_name):
        return CaptureStartPreparation(status='adapter_unavailable')

    probed_filters: tuple[bool, bool] | None = None
    if was_unbound or (not broadcast_support and not multicast_support):
        probed = check_broadcast_multicast_support(pcap_device_name)
        if probed != (broadcast_support, multicast_support):
            probed_filters = probed

    return CaptureStartPreparation(status='ready', matching_adapter=matching_adapter, probed_filters=probed_filters)
