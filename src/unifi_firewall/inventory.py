from collections import Counter
from uuid import UUID

from .models.network import Network
from .models.zone import FirewallZone


def classify_members(
    networks: list[Network],
    zones: list[FirewallZone],
    resources: dict[str, set[UUID]],
) -> dict[UUID, dict[UUID, str]]:
    sources = {
        **resources,
        "network": {network.id for network in networks},
    }

    counts = Counter(uid for ids in sources.values() for uid in ids)

    kinds = {
        uid: kind if counts[uid] == 1 else "ambiguous"
        for kind, ids in sources.items()
        for uid in ids
    }

    return {
        zone.id: {uid: kinds.get(uid, "unresolved") for uid in zone.network_ids}
        for zone in zones
        if zone.network_ids is not None
    }
