"""Network interface models and registry.

This module provides dataclasses and utilities for managing network interface information,
including the Interface class, SelectedInterfaceRow, NeighbourEntry, and the AllInterfaces registry.
"""

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, ClassVar, NamedTuple

from session_sniffer.networking.adapters_info import IF_OPER_STATUS_NOT_PRESENT, MEDIA_CONNECT_STATE_DISCONNECTED, NETWORK_ADAPTER_DISABLED
from session_sniffer.networking.exceptions import InterfaceAlreadyExistsError

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator


# Display values for the Type column in the interface selection dialog.
INTERFACE_TYPE_INTERFACE = 'Interface'
INTERFACE_TYPE_NEIGHBOUR = 'Neighbour'
INTERFACE_TYPE_BRIDGED = 'Bridged'
INTERFACE_TYPE_SHARED = 'Shared'
INTERFACE_TYPE_SHARING = 'Sharing'


class NeighbourEntry(NamedTuple):
    """Represent a single neighbour entry for an interface."""

    ip_address: str
    mac_address: str
    vendor_name: str | None = None


@dataclass(kw_only=True, slots=True)
class InterfaceIdentity:
    """Identity fields for a network interface."""

    index: int
    name: str
    description: str
    mac_address: str | None
    device_name: str | None
    vendor_name: str | None
    adapter_guid: str | None = None


@dataclass(kw_only=True, slots=True)
class InterfaceTraffic:
    """Traffic statistics for a network interface."""

    packets_sent: int
    packets_recv: int
    transmit_link_speed: int
    receive_link_speed: int


@dataclass(kw_only=True, slots=True)
class Interface:
    """Represent a network interface and its live capture-related stats."""

    identity: InterfaceIdentity
    traffic: InterfaceTraffic
    ip_enabled: bool
    state: int
    media_connect_state: int
    interface_type: str = INTERFACE_TYPE_INTERFACE
    ip_addresses: list[str] = field(default_factory=list[str])
    gateway_addresses: list[str] = field(default_factory=list[str])
    neighbour_entries: list[NeighbourEntry] = field(default_factory=list[NeighbourEntry])

    def add_neighbour_entry(self, neighbour_entry: NeighbourEntry) -> None:
        """Add a neighbour entry for the given interface."""
        if neighbour_entry not in self.neighbour_entries:
            self.neighbour_entries.append(neighbour_entry)

    def is_interface_inactive(self) -> bool:
        """Determine if an interface is inactive based on lack of traffic, IP addresses, and identifying details."""
        return (
            self.state in (NETWORK_ADAPTER_DISABLED, IF_OPER_STATUS_NOT_PRESENT)
            or self.media_connect_state == MEDIA_CONNECT_STATE_DISCONNECTED
            or not self.ip_addresses
            or (not self.traffic.packets_sent and not self.traffic.packets_recv)
        )


@dataclass(frozen=True, kw_only=True, slots=True)
class SelectedInterfaceRow:
    """Immutable reference to a user's chosen interface row.

    Holds only the live `Interface` object plus the row-specific selectors
    (`ip_address`, `is_neighbour`). Other commonly-needed fields are exposed as
    read-only properties that delegate to the live `Interface` so callers
    always see fresh data and we never duplicate state.
    """

    interface: Interface
    ip_address: str
    is_neighbour: bool

    @property
    def name(self) -> str:
        """Interface friendly name."""
        return self.interface.identity.name

    @property
    def description(self) -> str:
        """Interface description."""
        return self.interface.identity.description

    @property
    def device_name(self) -> str | None:
        r"""Pcap device name (e.g. `\Device\NPF_{GUID}`)."""
        return self.interface.identity.device_name

    @property
    def gateway_ip(self) -> str | None:
        """First gateway IP for this interface, if any."""
        return self.interface.gateway_addresses[0] if self.interface.gateway_addresses else None

    @property
    def mac_address(self) -> str | None:
        """MAC for this row: neighbour MAC when `is_neighbour`, else interface MAC (or `None` if unavailable)."""
        if self.is_neighbour:
            return next(
                (neighbour.mac_address for neighbour in self.interface.neighbour_entries if neighbour.ip_address == self.ip_address),
                None,
            )
        return self.interface.identity.mac_address

    @property
    def vendor_name(self) -> str | None:
        """Vendor for this row: neighbour vendor when `is_neighbour`, else interface vendor."""
        if self.is_neighbour:
            return next(
                (neighbour.vendor_name for neighbour in self.interface.neighbour_entries if neighbour.ip_address == self.ip_address),
                None,
            )
        return self.interface.identity.vendor_name


class AllInterfaces:
    """Store and query discovered network interfaces by index and name."""

    _snapshot: ClassVar[tuple[dict[int, Interface], dict[str, int]]] = ({}, {})

    @classmethod
    def iterate(cls) -> Iterator[Interface]:
        """Yield each interface from the active interface snapshot.

        Yields:
            Each registered `Interface` object.
        """
        interfaces, _ = cls._snapshot
        yield from list(interfaces.values())

    @classmethod
    def get_interface(cls, index: int) -> Interface | None:
        """Retrieve an interface by its `index`.

        Args:
            index: The index of the interface to retrieve.

        Returns:
            The interface matching the index, or None if not found.
        """
        return cls._snapshot[0].get(index)

    @classmethod
    def get_interface_by_name(cls, name: str) -> Interface | None:
        """Retrieve an interface by its `name`, case-insensitively.

        Args:
            name: The name of the interface to retrieve.

        Returns:
            The interface matching the name, or None if not found.
        """
        interfaces, name_map = cls._snapshot
        index = name_map.get(name.casefold())
        return interfaces.get(index) if index is not None else None

    @classmethod
    def replace_all(cls, interfaces: Iterable[Interface]) -> None:
        """Atomically replace all registered interfaces so concurrent readers never observe an empty or torn registry.

        Args:
            interfaces: The full collection of interfaces to register.

        Raises:
            InterfaceAlreadyExistsError: If two interfaces share the same index.
        """
        new_interfaces: dict[int, Interface] = {}
        new_name_map: dict[str, int] = {}
        for interface in interfaces:
            idx = interface.identity.index
            if idx in new_interfaces:
                raise InterfaceAlreadyExistsError(idx, interface.identity.name)
            new_interfaces[idx] = interface
            if interface.identity.name:
                new_name_map[interface.identity.name.casefold()] = idx
        cls._snapshot = (new_interfaces, new_name_map)

    @classmethod
    def rename_interface(cls, old_name: str, new_name: str) -> None:
        """Update the registry name lookup map when an interface's friendly name changes."""
        interfaces, name_map = cls._snapshot
        old_key = old_name.casefold()
        index = name_map.get(old_key)
        if index is None:
            return
        new_name_map = dict(name_map)
        new_name_map.pop(old_key, None)
        if new_name:
            new_name_map[new_name.casefold()] = index
            interface = interfaces.get(index)
            if interface is not None:
                interface.identity.name = new_name
        cls._snapshot = (interfaces, new_name_map)

    @classmethod
    def clear(cls) -> None:
        """Remove all interfaces from the registry."""
        cls._snapshot = ({}, {})
