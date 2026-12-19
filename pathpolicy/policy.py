"""FR3 & FR4: Pairwise and full-chain inter-service access control policies."""

from __future__ import annotations

from typing import Iterable

from pathpolicy.models import Chain, Decision, Hop


def _format_chain(chain: Chain) -> str:
    return " -> ".join(chain) if chain else "<empty>"


class PairwisePolicy:
    """Allows a call chain if every adjacent service hop (A -> B) is permitted."""

    name: str = "PairwisePolicy"

    def __init__(
        self,
        allowed_hops: Iterable[Hop],
        allowed_singletons: Iterable[str] = (),
    ) -> None:
        self._allowed_hops: frozenset[Hop] = frozenset(allowed_hops)
        self._allowed_singletons: frozenset[str] = frozenset(allowed_singletons)

    @property
    def allowed_hops(self) -> frozenset[Hop]:
        return self._allowed_hops

    @property
    def allowed_singletons(self) -> frozenset[str]:
        return self._allowed_singletons

    @classmethod
    def from_chains(cls, chains: Iterable[Chain]) -> PairwisePolicy:
        hops: set[Hop] = set()
        singletons: set[str] = set()
        for chain in chains:
            if len(chain) == 1:
                singletons.add(chain[0])
            else:
                for src, dst in zip(chain, chain[1:]):
                    hops.add((src, dst))
                    singletons.add(src)
                    singletons.add(dst)
        return cls(allowed_hops=hops, allowed_singletons=singletons)

    def evaluate(self, chain: Chain) -> Decision:
        if not chain:
            return Decision(
                allowed=False,
                reason="Denied by PairwisePolicy: empty call chain.",
            )

        if len(chain) == 1:
            service = chain[0]
            if service in self._allowed_singletons:
                return Decision(
                    allowed=True,
                    reason=f"Allowed by PairwisePolicy: single-service chain '{service}' is permitted.",
                )
            return Decision(
                allowed=False,
                reason=f"Denied by PairwisePolicy: service '{service}' is not permitted.",
            )

        for src, dst in zip(chain, chain[1:]):
            if (src, dst) not in self._allowed_hops:
                return Decision(
                    allowed=False,
                    reason=(
                        f"Denied by PairwisePolicy: disallowed hop "
                        f"{src} -> {dst} in chain {_format_chain(chain)}."
                    ),
                )

        return Decision(
            allowed=True,
            reason=(
                f"Allowed by PairwisePolicy: all {len(chain) - 1} hop(s) "
                f"in {_format_chain(chain)} are permitted."
            ),
        )


class ChainPolicy:
    """Allows a call chain only if the exact full root-to-leaf path is permitted."""

    name: str = "ChainPolicy"

    def __init__(self, allowed_chains: Iterable[Chain]) -> None:
        self._allowed_chains: frozenset[Chain] = frozenset(allowed_chains)

    @property
    def allowed_chains(self) -> frozenset[Chain]:
        return self._allowed_chains

    @classmethod
    def from_chains(cls, chains: Iterable[Chain]) -> ChainPolicy:
        return cls(allowed_chains=chains)

    def evaluate(self, chain: Chain) -> Decision:
        if not chain:
            return Decision(
                allowed=False,
                reason="Denied by ChainPolicy: empty call chain.",
            )

        if chain in self._allowed_chains:
            return Decision(
                allowed=True,
                reason=f"Allowed by ChainPolicy: chain {_format_chain(chain)} is permitted.",
            )

        return Decision(
            allowed=False,
            reason=(
                f"Denied by ChainPolicy: chain {_format_chain(chain)} "
                f"is not in the allowed chains."
            ),
        )
