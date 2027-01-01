from collections import Counter

from .models.matching import ListReference, MatchingList
from .models.policy import FirewallPolicy


def audit_lists(
    policies: list[FirewallPolicy],
    lists: list[MatchingList],
) -> dict[str, int]:
    kinds = {row.id: row.type for row in lists}

    refs = Counter(
        (f.list_id, expected)
        for p in policies
        for endpoint in (p.source, p.destination)
        if (filters := endpoint.filters) is not None
        for f, expected in (
            (filters.addresses, "IPV4_ADDRESSES"),
            (filters.ports, "PORTS"),
        )
        if isinstance(f, ListReference)
    )

    used = {uid for uid, _ in refs}

    signatures = Counter(
        (
            row.type,
            tuple(sorted((item.type, str(item.value)) for item in row.items)),
        )
        for row in lists
        if row.items
    )

    return {
        "references": sum(refs.values()),
        "referenced_lists": len(used.intersection(kinds)),
        "unreferenced_lists": len(kinds.keys() - used),
        "missing_ids": len(used - kinds.keys()),
        "wrong_type_references": sum(
            n for (uid, kind), n in refs.items() if kinds.get(uid, kind) != kind
        ),
        "empty_lists": sum(not row.items for row in lists),
        "duplicate_groups": sum(n > 1 for n in signatures.values()),
    }
