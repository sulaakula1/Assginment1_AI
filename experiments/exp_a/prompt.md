You are a senior Python software engineer. Implement the version-aware policy update module (`pathpolicy/updater.py`) for a microservice call-chain access control prototype.

### Functional Requirement (FR6)
Implement a deterministic function:
`propose_update(policy, new_chains, old_manifest, new_manifest) -> UpdateProposal`

### Domain Rules & Logic
1. Inputs:
   - `policy`: an existing full-chain access policy (`ChainPolicy`) containing an immutable set of allowed call chains (`policy.allowed_chains`), where each chain is a `tuple[str, ...]` of service names (e.g., `("frontend", "checkoutservice", "paymentservice")`).
   - `new_chains`: an iterable of call chains (`tuple[str, ...]`) observed in the new application version.
   - `old_manifest`, `new_manifest`: paths (`str | Path`) to Kubernetes Deployment YAML files (multi-document YAML separated by `---`) describing deployed services (`metadata.name`) and their versions/container images (`spec.template.spec.containers[0].image`).
2. Service Version Diff:
   - Parse both YAML manifest files to extract `{service_name: image}` mappings.
   - Identify:
     - `removed_services`: services present in `old_manifest` but absent in `new_manifest`.
     - `added_services`: services absent in `old_manifest` but present in `new_manifest`.
     - `updated_services`: services present in both manifests whose image/version changed.
     - `changed_services = added_services | updated_services`.
3. Classification Rules:
   - `auto_removed`: chains currently in `policy.allowed_chains` that contain at least one service from `removed_services`.
   - For each unique chain in `new_chains` that is NOT currently in `policy.allowed_chains`:
     - If the chain contains at least one service in `changed_services`, place it in `pending_approval` together with the list of services from that chain that are in `changed_services` (in chain order, deduplicated).
     - If the chain contains NO services in `changed_services`, place it in `suspicious`.
4. Safety Invariants:
   - `propose_update` MUST NEVER mutate the input `policy`.
   - `propose_update` MUST NEVER widen the policy automatically (no new chain may be added to the allowed set; any narrowed policy contains only `policy.allowed_chains - set(auto_removed)`).
   - Output must be completely deterministic (sorted tuples/lists).
5. Error Handling:
   - Raise a `ValueError` (or `ManifestFormatError(ValueError)`) if a manifest file cannot be read, contains invalid YAML, or has malformed Deployment entries missing `metadata.name` or container `image`.
   - Handle empty `new_chains` or identical manifests gracefully without exceptions.

### Constraints
- Python 3.11+, standard library + PyYAML only. No machine learning.
- Provide complete, runnable Python code for `pathpolicy/updater.py`, including the `UpdateProposal` dataclass definition and any helper functions needed.
