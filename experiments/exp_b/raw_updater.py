"""Version-aware policy update proposals (FR6).

``propose_update`` compares an existing full-chain access policy with the call
chains observed in a new application version and with the Kubernetes
Deployment manifests of the old and new versions. It returns an
:class:`UpdateProposal` that

* lists allowed chains that touch a removed service (``auto_removed``),
* lists newly observed chains that touch an added/updated service and therefore
  need human approval (``pending_approval``), and
* lists newly observed chains that touch *no* changed service and are therefore
  unexplained by the release (``suspicious``).

Safety invariants
-----------------
* The input policy is never mutated: it is only read, and a snapshot taken
  before the analysis is compared with the policy afterwards.
* The policy is never widened: the proposal only *describes* candidate
  additions; :attr:`UpdateProposal.resulting_allowed` can only shrink the
  allowed set.
* Output is deterministic: every collection in the proposal is a sorted tuple.

Assumptions
-----------
* A chain is "allowed" by the policy iff it is an exact member of the policy's
  set of allowed chains (no prefix/wildcard semantics).
* A service is identified by its Deployment's ``metadata.name``. Its version is
  the sorted set of ``(container name, image)`` pairs of the pod template plus
  any ``version`` / ``app.kubernetes.io/version`` label. A change to either
  counts as an update.
* Only ``kind: Deployment`` objects (also inside ``kind: List``) describe
  services; other kinds (Service, ConfigMap, ...) are ignored.

Python 3.11+, standard library + PyYAML.
"""

from __future__ import annotations

import os
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeAlias

import yaml

__all__ = [
    "Chain",
    "ManifestError",
    "ChainError",
    "PendingChain",
    "UpdateProposal",
    "extract_service_versions",
    "propose_update",
]

Chain: TypeAlias = tuple[str, ...]
ManifestInput: TypeAlias = "str | os.PathLike[str] | Mapping[str, Any] | Sequence[Mapping[str, Any]]"

_VERSION_LABEL_KEYS = ("version", "app.kubernetes.io/version")


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #
class ManifestError(ValueError):
    """Raised when a Kubernetes manifest is missing, unparsable or malformed."""


class ChainError(ValueError):
    """Raised when a call chain (in the policy or in ``new_chains``) is invalid."""


# --------------------------------------------------------------------------- #
# Result types
# --------------------------------------------------------------------------- #
@dataclass(frozen=True, slots=True)
class PendingChain:
    """A newly observed chain that needs approval.

    ``changed_services`` lists the chain's services that were added or updated,
    in the order they first appear in the chain (duplicates removed).
    """

    chain: Chain
    changed_services: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class UpdateProposal:
    """Deterministic, read-only result of :func:`propose_update`."""

    removed_services: tuple[str, ...]
    added_services: tuple[str, ...]
    updated_services: tuple[str, ...]
    changed_services: tuple[str, ...]
    auto_removed: tuple[Chain, ...]
    pending_approval: tuple[PendingChain, ...]
    suspicious: tuple[Chain, ...]
    #: Allowed chains of the input policy that survive ``auto_removed``.
    #: Always a subset of the input policy (never widened).
    resulting_allowed: tuple[Chain, ...]

    @property
    def has_changes(self) -> bool:
        return bool(self.auto_removed or self.pending_approval or self.suspicious)

    def to_dict(self) -> dict[str, Any]:
        """JSON-friendly representation (lists instead of tuples)."""
        return {
            "removed_services": list(self.removed_services),
            "added_services": list(self.added_services),
            "updated_services": list(self.updated_services),
            "changed_services": list(self.changed_services),
            "auto_removed": [list(c) for c in self.auto_removed],
            "pending_approval": [
                {"chain": list(p.chain), "changed_services": list(p.changed_services)}
                for p in self.pending_approval
            ],
            "suspicious": [list(c) for c in self.suspicious],
            "resulting_allowed": [list(c) for c in self.resulting_allowed],
        }


# --------------------------------------------------------------------------- #
# Chain helpers
# --------------------------------------------------------------------------- #
def _normalize_chain(raw: Any, *, where: str) -> Chain:
    """Validate one chain and return it as a tuple of service names."""
    if isinstance(raw, (str, bytes)) or not isinstance(raw, Sequence):
        raise ChainError(
            f"{where}: a chain must be a tuple/list of service names, got {type(raw).__name__}: {raw!r}"
        )
    if len(raw) == 0:
        raise ChainError(f"{where}: a chain must contain at least one service")
    for i, svc in enumerate(raw):
        if not isinstance(svc, str):
            raise ChainError(
                f"{where}: service #{i} must be a str, got {type(svc).__name__}: {svc!r}"
            )
        if not svc.strip() or svc != svc.strip():
            raise ChainError(f"{where}: service #{i} is empty or has surrounding whitespace: {svc!r}")
    return tuple(raw)


def _policy_chains(policy: Any) -> frozenset[Chain]:
    """Read (never modify) the allowed chains of a ``ChainPolicy``.

    Accepts an object exposing ``allowed_chains``, ``chains`` or ``allowed``,
    or a plain iterable of chains (set, frozenset, list, ...).
    """
    if policy is None:
        raise ValueError("policy must not be None")
    source: Any = None
    for attr in ("allowed_chains", "chains", "allowed"):
        if hasattr(policy, attr):
            source = getattr(policy, attr)
            if callable(source):
                raise ValueError(
                    f"policy.{attr} is callable; expected a collection of chains"
                )
            break
    else:
        source = policy
    if isinstance(source, (str, bytes, Mapping)) or not isinstance(source, Iterable):
        raise ValueError(
            f"cannot read allowed chains from policy of type {type(policy).__name__}"
        )
    return frozenset(
        _normalize_chain(c, where=f"policy chain {c!r}") for c in list(source)
    )


# --------------------------------------------------------------------------- #
# Manifest helpers
# --------------------------------------------------------------------------- #
def _load_documents(manifest: Any, label: str) -> list[Any]:
    if manifest is None:
        raise ManifestError(f"{label}: manifest must not be None")
    if isinstance(manifest, (str, os.PathLike)):
        path = Path(manifest)
        if not path.is_file():
            raise ManifestError(f"{label}: manifest file not found: {path}")
        try:
            with path.open("r", encoding="utf-8") as fh:
                return list(yaml.safe_load_all(fh))
        except yaml.YAMLError as exc:
            raise ManifestError(f"{label}: invalid YAML in {path}: {exc}") from exc
        except (OSError, UnicodeDecodeError) as exc:
            raise ManifestError(f"{label}: cannot read {path}: {exc}") from exc
    if isinstance(manifest, Mapping):
        return [manifest]
    if isinstance(manifest, Sequence) and not isinstance(manifest, (str, bytes)):
        return list(manifest)
    raise ManifestError(
        f"{label}: expected a file path, a mapping or a list of mappings, got {type(manifest).__name__}"
    )


def _iter_objects(docs: Iterable[Any], label: str) -> Iterable[Mapping[str, Any]]:
    for idx, doc in enumerate(docs):
        if doc is None:  # empty YAML document ("---" with nothing after it)
            continue
        if not isinstance(doc, Mapping):
            raise ManifestError(f"{label}: document #{idx} is not a mapping: {doc!r}")
        kind = doc.get("kind")
        if not isinstance(kind, str) or not kind:
            raise ManifestError(f"{label}: document #{idx} has no valid 'kind'")
        if kind == "List":
            items = doc.get("items")
            if not isinstance(items, list):
                raise ManifestError(f"{label}: document #{idx} (List) has no 'items' list")
            yield from _iter_objects(items, f"{label} List#{idx}")
        else:
            yield doc


def _get_mapping(obj: Mapping[str, Any], key: str, ctx: str, *, required: bool) -> Mapping[str, Any]:
    value = obj.get(key)
    if value is None:
        if required:
            raise ManifestError(f"{ctx}: missing '{key}'")
        return {}
    if not isinstance(value, Mapping):
        raise ManifestError(f"{ctx}: '{key}' must be a mapping")
    return value


def _deployment_version(dep: Mapping[str, Any], name: str, label: str) -> str:
    ctx = f"{label}: Deployment '{name}'"
    metadata = _get_mapping(dep, "metadata", ctx, required=True)
    spec = _get_mapping(dep, "spec", ctx, required=True)
    template = _get_mapping(spec, "template", f"{ctx} spec", required=True)
    tmpl_meta = _get_mapping(template, "metadata", f"{ctx} template", required=False)
    pod_spec = _get_mapping(template, "spec", f"{ctx} template", required=True)

    containers = pod_spec.get("containers")
    if not isinstance(containers, list) or not containers:
        raise ManifestError(f"{ctx}: spec.template.spec.containers must be a non-empty list")

    pairs: list[tuple[str, str]] = []
    seen: set[str] = set()
    for i, c in enumerate(containers):
        if not isinstance(c, Mapping):
            raise ManifestError(f"{ctx}: container #{i} is not a mapping")
        cname, image = c.get("name"), c.get("image")
        if not isinstance(cname, str) or not cname:
            raise ManifestError(f"{ctx}: container #{i} has no valid 'name'")
        if not isinstance(image, str) or not image.strip():
            raise ManifestError(f"{ctx}: container '{cname}' has no valid 'image'")
        if cname in seen:
            raise ManifestError(f"{ctx}: duplicate container name '{cname}'")
        seen.add(cname)
        pairs.append((cname, image.strip()))

    version_label: str | None = None
    for labels_src in (
        _get_mapping(metadata, "labels", ctx, required=False),
        _get_mapping(tmpl_meta, "labels", f"{ctx} template", required=False),
    ):
        for key in _VERSION_LABEL_KEYS:
            if key in labels_src and labels_src[key] is not None:
                version_label = str(labels_src[key])
                break
        if version_label is not None:
            break

    images = ",".join(f"{n}={img}" for n, img in sorted(pairs))
    return f"version={version_label};{images}" if version_label is not None else images


def extract_service_versions(manifest: ManifestInput, *, label: str = "manifest") -> dict[str, str]:
    """Return ``{service_name: version_signature}`` for all Deployments.

    Raises :class:`ManifestError` if the manifest is unreadable, malformed,
    contains duplicate Deployment names, or contains no Deployment at all
    (an empty manifest would otherwise make every service look "removed").
    """
    docs = _load_documents(manifest, label)
    versions: dict[str, str] = {}
    for obj in _iter_objects(docs, label):
        if obj.get("kind") != "Deployment":
            continue
        metadata = _get_mapping(obj, "metadata", f"{label}: Deployment", required=True)
        name = metadata.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ManifestError(f"{label}: Deployment without a valid metadata.name")
        if name in versions:
            raise ManifestError(f"{label}: duplicate Deployment '{name}'")
        versions[name] = _deployment_version(obj, name, label)
    if not versions:
        raise ManifestError(f"{label}: no Deployment objects found")
    return versions


# --------------------------------------------------------------------------- #
# Main entry point
# --------------------------------------------------------------------------- #
def propose_update(
    policy: Any,
    new_chains: Iterable[Sequence[str]],
    old_manifest: ManifestInput,
    new_manifest: ManifestInput,
) -> UpdateProposal:
    """Propose (never apply) a policy update for a new application version.

    :param policy: existing ``ChainPolicy`` (or any iterable of chains); read only.
    :param new_chains: call chains observed in the new version. Duplicates are ignored.
    :param old_manifest: Deployment manifest(s) of the old version (path or parsed YAML).
    :param new_manifest: Deployment manifest(s) of the new version (path or parsed YAML).
    :raises ManifestError: invalid or malformed manifest.
    :raises ChainError: invalid chain in ``policy`` or ``new_chains``.
    :raises ValueError: ``policy`` or ``new_chains`` is of an unusable type.
    """
    # Validate everything up front so we fail before producing partial output.
    allowed = _policy_chains(policy)

    if new_chains is None or isinstance(new_chains, (str, bytes, Mapping)) or not isinstance(
        new_chains, Iterable
    ):
        raise ValueError("new_chains must be an iterable of chains")
    observed: set[Chain] = {
        _normalize_chain(c, where=f"new_chains[{i}]") for i, c in enumerate(new_chains)
    }

    old_versions = extract_service_versions(old_manifest, label="old_manifest")
    new_versions = extract_service_versions(new_manifest, label="new_manifest")

    # Service version diff.
    old_names, new_names = set(old_versions), set(new_versions)
    removed = old_names - new_names
    added = new_names - old_names
    updated = {s for s in old_names & new_names if old_versions[s] != new_versions[s]}
    changed = added | updated

    # Classification.
    auto_removed = {c for c in allowed if removed.intersection(c)}

    pending: list[PendingChain] = []
    suspicious: list[Chain] = []
    for chain in observed - allowed:
        hits = tuple(dict.fromkeys(s for s in chain if s in changed))
        if hits:
            pending.append(PendingChain(chain=chain, changed_services=hits))
        else:
            suspicious.append(chain)

    resulting = allowed - auto_removed

    # Safety checks: no mutation of the input policy, no widening.
    if _policy_chains(policy) != allowed:
        raise RuntimeError("internal error: input policy was modified during propose_update")
    if not resulting <= allowed:
        raise RuntimeError("internal error: proposal would widen the policy")

    return UpdateProposal(
        removed_services=tuple(sorted(removed)),
        added_services=tuple(sorted(added)),
        updated_services=tuple(sorted(updated)),
        changed_services=tuple(sorted(changed)),
        auto_removed=tuple(sorted(auto_removed)),
        pending_approval=tuple(sorted(pending, key=lambda p: p.chain)),
        suspicious=tuple(sorted(suspicious)),
        resulting_allowed=tuple(sorted(resulting)),
    )
