from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from time import monotonic
from uuid import UUID

from .client import Site, UniFiClient
from .exceptions import ConfigurationError
from .models.matching import MatchingList
from .models.network import Network
from .models.policy import FirewallPolicy
from .models.zone import FirewallZone
from .ordering import Pair, PolicyOrder


@dataclass(frozen=True, slots=True, repr=False)
class Snapshot:
    started: datetime
    finished: datetime
    seconds: float

    site: Site

    networks: tuple[Network, ...]
    zones: tuple[FirewallZone, ...]
    policies: tuple[FirewallPolicy, ...]
    lists: tuple[MatchingList, ...]

    wan: frozenset[UUID]
    vpn_server: frozenset[UUID]
    tunnel: frozenset[UUID]

    orders: tuple[tuple[Pair, PolicyOrder], ...]


def collect_snapshot(
    client: UniFiClient,
    site_id: UUID | str,
    progress: Callable[[str], None] = lambda _: None,
) -> Snapshot:
    uid = UUID(str(site_id))

    started = datetime.now(UTC)
    clock = monotonic()

    progress("Checking site access")

    sites = {site.id: site for site in client.list_sites()}

    if uid not in sites:
        raise ConfigurationError("Configured site unavailable")

    progress("Reading networks, zones and supporting resources")

    networks = tuple(client.list_networks(uid))
    zones = tuple(client.list_firewall_zones(uid))

    resources = client.zone_resource_ids(uid)

    lists = tuple(client.list_traffic_matching_lists(uid))

    progress("Reading firewall policies")

    policies = tuple(client.list_firewall_policies(uid))

    pairs = sorted(
        {
            (
                policy.source.zone_id,
                policy.destination.zone_id,
            )
            for policy in policies
            if policy.metadata.origin == "USER_DEFINED"
        }
    )

    orders: list[tuple[Pair, PolicyOrder]] = []

    for index, pair in enumerate(pairs, 1):
        progress(f"Ordering {index}/{len(pairs)}")

        orders.append((pair, client.get_policy_order(uid, *pair)))

    return Snapshot(
        started=started,
        finished=datetime.now(UTC),
        seconds=monotonic() - clock,
        site=sites[uid],
        networks=networks,
        zones=zones,
        policies=policies,
        lists=lists,
        wan=frozenset(resources["wan"]),
        vpn_server=frozenset(resources["vpn_server"]),
        tunnel=frozenset(resources["tunnel"]),
        orders=tuple(orders),
    )
