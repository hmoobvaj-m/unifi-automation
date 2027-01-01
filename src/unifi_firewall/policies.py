"""Offline comparison of the fields preserved by the inventory model."""

import json
from dataclasses import dataclass, field

from .models.policy import FirewallPolicy


@dataclass(frozen=True, slots=True)
class PolicyKey:
    """Candidate match within one snapshot. Never export or use for deployment."""

    _canonical: str = field(repr=False)


def policy_key(policy: FirewallPolicy) -> PolicyKey:
    """Ignore identity, provenance and position. Preserve unknown array ordering."""
    data = policy.model_dump(
        mode="json",
        by_alias=True,
        exclude={"id", "name", "description", "index", "metadata"},
    )
    if policy.states is not None:
        data["connectionStateFilter"] = sorted(set(policy.states))
    return PolicyKey(json.dumps(data, sort_keys=True, allow_nan=False))
