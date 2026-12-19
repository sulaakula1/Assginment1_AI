"""Version-aware policy update proposals (FR6).

This module answers one question: given an existing full-chain access policy,
the call chains observed in a new application version, and the Kubernetes
manifests of the old and new versions, what should change in the policy?

``propose_update`` never changes the policy. It returns an
:class:`UpdateProposal` that sorts the evidence into three groups:

* ``auto_removed`` -- currently allowed chains that pass through a service that
  no longer exists. They can be dropped safely, because dropping them only
  *narrows* the policy.
* ``pending_approval`` -- new chains that touch at least one added or updated
  service. These are plausible consequences of the release, but a human must
  approve them; the module never widens the policy by itself.
* ``suspicious`` -- new chains made only of unchanged services. Nothing in the
  release explains them, so they are flagged for investigation.

Every collection in the result is a sorted tuple, so the output for a given
input is deterministic: it does not depend on set iteration order, input order,
duplicates in ``new_chains`` or ``PYTHONHASHSEED``.

Integration notes
-----------------
* The policy is read with duck typing (see :func:`_allowed_chains`), so the
  module works with a ``ChainPolicy`` that exposes its allowed chains as
  ``chains``, ``allowed_chains``, ``allowed`` or ``paths`` (as an attribute or a
  zero-argument method), or with a plain set or list of chains.
* Every error is a subclass of ``ValueError``, so callers and tests that expect
  ``ValueError`` keep working, and they can still tell manifest errors
  (:class:`ManifestError`) from chain errors (:class:`ChainError`).
"""

from __future__ import annotations

import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NamedTuple, TypeAlias

import yaml

__all__ = [
    "Chain",
    "ChainError",
    "ManifestError",
    "PendingChain",
    "ServiceVersion",
    "UpdateError",
    "UpdateProposal",
    "VersionDiff",
    "diff_manifests",
    "load_service_versions",
    "propose_update",
]

Chain: TypeAlias = tuple[str, ...]

#: Kinds of Kubernetes workload that describe a deployed service. The spec talks
#: about Deployments; StatefulSets and DaemonSets carry the same pod template,
#: so they are read the same way. Every other kind (Service, ConfigMap,
#: ServiceAccount, ...) is ignored.
WORKLOAD_KINDS: frozenset[str] = frozenset({"Deployment", "StatefulSet", "DaemonSet"})

#: Pod-template labels that, when present, carry an explicit version.
_VERSION_LABELS: tuple[str, ...] = ("version", "app.kubernetes.io/version")

#: Names under which a policy object may expose its allowed chains.
_POLICY_CHAIN_ATTRS: tuple[str, ...] = ("chains", "allowed_chains", "allowed", "paths")


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #
class UpdateError(ValueError):
    """Base error for the policy updater."""


class ManifestError(UpdateError):
    """A manifest is missing, unreadable or malformed."""


class ChainError(UpdateError):
    """A call chain (in the policy or in ``new_chains``) is invalid."""


# --------------------------------------------------------------------------- #
# Result types
# --------------------------------------------------------------------------- #
class ServiceVersion(NamedTuple):
    """What identifies one deployed version of a service.

    Two versions are equal only if the explicit version label and every
    container image are equal. Changing either one makes the service "updated".
    """

    label: str | None
    images: tuple[tuple[str, str], ...]  # sorted (container name, image) pairs


class PendingChain(NamedTuple):
    """A new chain awaiting approval and the changed services that explain it.

    It unpacks like a pair: ``chain, services = pending``.
    """

    chain: Chain
    changed_services: tuple[str, ...]  # in the order they first appear in the chain


@dataclass(frozen=True, slots=True)
class VersionDiff:
    """Service-level difference between two manifests (all tuples sorted)."""

    removed_services: tuple[str, ...]
    added_services: tuple[str, ...]
    updated_services: tuple[str, ...]

    @property
    def changed_services(self) -> tuple[str, ...]:
        """``added_services | updated_services``, sorted."""
        return tuple(sorted(set(self.added_services) | set(self.updated_services)))

    @property
    def is_empty(self) -> bool:
        return not (self.removed_services or self.added_services or self.updated_services)


@dataclass(frozen=True, slots=True)
class UpdateProposal:
    """Proposed policy change. It is advice only: nothing has been applied."""

    auto_removed: tuple[Chain, ...]
    pending_approval: tuple[PendingChain, ...]
    suspicious: tuple[Chain, ...]
    removed_services: tuple[str, ...]
    added_services: tuple[str, ...]
    updated_services: tuple[str, ...]
    changed_services: tuple[str, ...]

    @property
    def pending_chains(self) -> tuple[Chain, ...]:
        """The chains in ``pending_approval``, without their explanations."""
        return tuple(p.chain for p in self.pending_approval)

    @property
    def is_noop(self) -> bool:
        """True when the proposal asks for no action at all."""
        return not (self.auto_removed or self.pending_approval or self.suspicious)

    def to_dict(self) -> dict[str, Any]:
        """JSON-serialisable form with a deterministic key and element order."""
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
        }


# --------------------------------------------------------------------------- #
# Chain validation
# --------------------------------------------------------------------------- #
def _normalize_chain(chain: Any, where: str) -> Chain:
    """Check one chain and return it as a tuple of stripped service names."""
    if isinstance(chain, (str, bytes)) or not isinstance(chain, (tuple, list)):
        raise ChainError(
            f"{where}: a call chain must be a tuple of service names, "
            f"got {type(chain).__name__}: {chain!r}"
        )
    if not chain:
        raise ChainError(f"{where}: empty call chain")
    names: list[str] = []
    for i, svc in enumerate(chain):
        if not isinstance(svc, str):
            raise ChainError(
                f"{where}: service #{i} in chain {chain!r} is "
                f"{type(svc).__name__}, expected str"
            )
        name = svc.strip()
        if not name:
            raise ChainError(f"{where}: service #{i} in chain {chain!r} is blank")
        names.append(name)
    return tuple(names)


def _normalize_chains(chains: Any, where: str) -> frozenset[Chain]:
    if chains is None:
        raise ChainError(f"{where}: expected an iterable of call chains, got None")
    if isinstance(chains, (str, bytes, Mapping)) or not isinstance(chains, Iterable):
        raise ChainError(
            f"{where}: expected an iterable of call chains, got {type(chains).__name__}"
        )
    return frozenset(_normalize_chain(c, where) for c in chains)


def _allowed_chains(policy: Any) -> frozenset[Chain]:
    """Read the policy's allowed chains without changing the policy.

    The chains are copied into a new frozenset, so nothing returned here is
    shared with ``policy``.
    """
    if policy is None:
        raise UpdateError("policy must not be None")
    if isinstance(policy, (set, frozenset, list, tuple)):
        return _normalize_chains(policy, "policy")
    for attr in _POLICY_CHAIN_ATTRS:
        if hasattr(policy, attr):
            value = getattr(policy, attr)
            if callable(value):
                value = value()
            return _normalize_chains(value, f"policy.{attr}")
    raise UpdateError(
        f"cannot read allowed chains from {type(policy).__name__}; expected one of "
        f"the attributes {', '.join(_POLICY_CHAIN_ATTRS)} or a collection of chains"
    )


# --------------------------------------------------------------------------- #
# Manifest parsing
# --------------------------------------------------------------------------- #
def _load_documents(manifest: Any) -> tuple[list[Any], str]:
    """Turn a path, a YAML string or a parsed structure into a list of documents."""
    if isinstance(manifest, os.PathLike) or (
        isinstance(manifest, str) and "\n" not in manifest
    ):
        path = Path(manifest)
        label = str(path)
        try:
            text = path.read_text(encoding="utf-8")
        except FileNotFoundError as exc:
            raise ManifestError(f"manifest file not found: {label}") from exc
        except (OSError, UnicodeDecodeError) as exc:
            raise ManifestError(f"cannot read manifest {label}: {exc}") from exc
    elif isinstance(manifest, str):
        text, label = manifest, "<yaml string>"
    else:
        # Already parsed. A list is read as several documents.
        if isinstance(manifest, list):
            return list(manifest), "<parsed manifest>"
        return [manifest], "<parsed manifest>"

    try:
        docs = list(yaml.safe_load_all(text))
    except yaml.YAMLError as exc:
        raise ManifestError(f"invalid YAML in {label}: {exc}") from exc
    return docs, label


def _req_mapping(value: Any, what: str, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ManifestError(f"{label}: {what} must be a mapping, got {type(value).__name__}")
    return value


def _workload_version(doc: Mapping[str, Any], label: str) -> tuple[str, ServiceVersion]:
    meta = _req_mapping(doc.get("metadata"), "metadata", label)
    name = meta.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ManifestError(f"{label}: {doc.get('kind')} without a valid metadata.name")
    name = name.strip()
    where = f"{label}: {doc['kind']} '{name}'"

    spec = _req_mapping(doc.get("spec"), "spec", where)
    template = _req_mapping(spec.get("template"), "spec.template", where)
    pod_spec = _req_mapping(template.get("spec"), "spec.template.spec", where)
    tmeta = template.get("metadata") or {}
    _req_mapping(tmeta, "spec.template.metadata", where)

    containers = pod_spec.get("containers")
    if not isinstance(containers, list) or not containers:
        raise ManifestError(f"{where}: spec.template.spec.containers must be a non-empty list")
    init_containers = pod_spec.get("initContainers") or []
    if not isinstance(init_containers, list):
        raise ManifestError(f"{where}: spec.template.spec.initContainers must be a list")

    images: dict[str, str] = {}
    for prefix, group in (("", containers), ("init:", init_containers)):
        for i, c in enumerate(group):
            c = _req_mapping(c, f"container #{i}", where)
            cname, image = c.get("name"), c.get("image")
            if not isinstance(cname, str) or not cname.strip():
                raise ManifestError(f"{where}: container #{i} has no valid name")
            if not isinstance(image, str) or not image.strip():
                raise ManifestError(f"{where}: container '{cname}' has no valid image")
            key = prefix + cname.strip()
            if key in images:
                raise ManifestError(f"{where}: duplicate container name '{cname}'")
            images[key] = image.strip()

    label_value: str | None = None
    for labels in (tmeta.get("labels"), meta.get("labels")):
        if isinstance(labels, Mapping):
            for key in _VERSION_LABELS:
                if labels.get(key) is not None:
                    label_value = str(labels[key])
                    break
        if label_value is not None:
            break

    return name, ServiceVersion(label_value, tuple(sorted(images.items())))


def _simple_version(name: Any, value: Any, label: str) -> tuple[str, ServiceVersion]:
    """One entry of the simplified ``service -> version`` format."""
    if not isinstance(name, str) or not name.strip():
        raise ManifestError(f"{label}: invalid service name {name!r}")
    name = name.strip()
    if isinstance(value, (str, int, float)) and not isinstance(value, bool):
        return name, ServiceVersion(str(value), ())
    if isinstance(value, Mapping):
        version, image = value.get("version"), value.get("image")
        if version is None and image is None:
            raise ManifestError(f"{label}: service '{name}' has neither version nor image")
        images = (("", str(image)),) if image is not None else ()
        return name, ServiceVersion(None if version is None else str(version), images)
    raise ManifestError(f"{label}: service '{name}' has an invalid version {value!r}")


def _iter_services(doc: Any, label: str) -> Iterable[tuple[str, ServiceVersion]]:
    if doc is None:  # empty YAML document, e.g. a trailing '---'
        return
    if not isinstance(doc, Mapping):
        raise ManifestError(
            f"{label}: each manifest document must be a mapping, got {type(doc).__name__}"
        )

    kind = doc.get("kind")
    if kind is not None:
        if not isinstance(kind, str):
            raise ManifestError(f"{label}: 'kind' must be a string")
        if kind == "List" or kind.endswith("List"):
            items = doc.get("items") or []
            if not isinstance(items, list):
                raise ManifestError(f"{label}: {kind}.items must be a list")
            for item in items:
                yield from _iter_services(item, label)
        elif kind in WORKLOAD_KINDS:
            yield _workload_version(doc, label)
        # Other Kubernetes kinds (Service, ConfigMap, ...) carry no version.
        return

    # Simplified formats, for parsed structures and test fixtures:
    #   {"services": {"frontend": "v1", ...}}
    #   {"services": [{"name": "frontend", "version": "v1"}, ...]}
    #   {"frontend": "v1", ...}
    services = doc["services"] if "services" in doc else doc
    if isinstance(services, Mapping):
        for name, value in services.items():
            yield _simple_version(name, value, label)
    elif isinstance(services, list):
        for i, entry in enumerate(services):
            entry = _req_mapping(entry, f"services[{i}]", label)
            yield _simple_version(entry.get("name"), dict(entry), label)
    else:
        raise ManifestError(f"{label}: 'services' must be a mapping or a list")


def load_service_versions(manifest: Any) -> dict[str, ServiceVersion]:
    """Read a manifest and return a ``service name -> version`` mapping.

    ``manifest`` may be a path (``str`` or ``os.PathLike``) to a YAML file with
    one or more documents, a YAML string, a parsed document (``dict``) or a list
    of parsed documents. A manifest with no workloads gives an empty mapping.

    Raises:
        ManifestError: the manifest cannot be read, is not valid YAML, is
            structurally malformed, or defines the same service twice.
    """
    docs, label = _load_documents(manifest)
    result: dict[str, ServiceVersion] = {}
    for idx, doc in enumerate(docs):
        where = f"{label} (document {idx})" if len(docs) > 1 else label
        for name, version in _iter_services(doc, where):
            if name in result:
                raise ManifestError(f"{where}: service '{name}' is defined more than once")
            result[name] = version
    return result


def diff_manifests(old_manifest: Any, new_manifest: Any) -> VersionDiff:
    """Compare the services and versions of two manifests."""
    old = load_service_versions(old_manifest)
    new = load_service_versions(new_manifest)
    old_names, new_names = old.keys(), new.keys()
    return VersionDiff(
        removed_services=tuple(sorted(old_names - new_names)),
        added_services=tuple(sorted(new_names - old_names)),
        updated_services=tuple(sorted(n for n in old_names & new_names if old[n] != new[n])),
    )


# --------------------------------------------------------------------------- #
# FR6
# --------------------------------------------------------------------------- #
def propose_update(
    policy: Any,
    new_chains: Iterable[Chain],
    old_manifest: Any,
    new_manifest: Any,
) -> UpdateProposal:
    """Propose how ``policy`` should change for a new application version.

    Args:
        policy: the current ``ChainPolicy`` (or a collection of allowed chains).
            It is only read and is never changed.
        new_chains: call chains observed in the new version. Duplicates are
            ignored, and lists are accepted as well as tuples.
        old_manifest, new_manifest: Kubernetes manifests (paths, YAML strings or
            parsed structures; see :func:`load_service_versions`).

    Returns:
        An :class:`UpdateProposal`. No chain is ever added to the allowed set:
        new chains are only *proposed* (``pending_approval``) or *flagged*
        (``suspicious``).

    Raises:
        ManifestError: a manifest is invalid.
        ChainError: a chain in ``policy`` or ``new_chains`` is invalid.
        UpdateError: the allowed chains cannot be read from ``policy``.
    """
    # Validate everything before doing any work, so the result is all-or-nothing.
    allowed = _allowed_chains(policy)
    observed = _normalize_chains(new_chains, "new_chains")
    diff = diff_manifests(old_manifest, new_manifest)

    removed = frozenset(diff.removed_services)
    changed = frozenset(diff.changed_services)

    auto_removed = tuple(sorted(c for c in allowed if removed.intersection(c)))

    pending: list[PendingChain] = []
    suspicious: list[Chain] = []
    for chain in sorted(observed - allowed):
        touched = tuple(dict.fromkeys(s for s in chain if s in changed))
        if touched:
            pending.append(PendingChain(chain, touched))
        else:
            suspicious.append(chain)

    return UpdateProposal(
        auto_removed=auto_removed,
        pending_approval=tuple(pending),
        suspicious=tuple(suspicious),
        removed_services=diff.removed_services,
        added_services=diff.added_services,
        updated_services=diff.updated_services,
        changed_services=diff.changed_services,
    )
