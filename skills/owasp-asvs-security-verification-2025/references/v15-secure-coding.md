# V15: Secure Coding and Architecture — Full Requirements

## Documentation Requirements

Document the secure development strategy, including:
- Dependency management policy (scanning, updating, approval)
- SBOM generation and maintenance
- Security architecture review process
- Component isolation model

## Requirements

### V15.1 — Dependency Management

| ID | Level | Requirement |
|----|-------|------------|
| V15.1.1 | L1 | Third-party dependencies are tracked in a manifest with pinned versions |
| V15.1.2 | L1 | Known-vulnerable dependencies are not deployed to production |
| V15.1.3 | L1 | Dependency scanning runs in CI/CD and blocks on critical/high findings |
| V15.1.4 | L2 | SBOM is generated and maintained for all applications |
| V15.1.5 | L2 | Dependencies are reviewed for security before adoption |
| V15.1.6 | L3 | Dependency signatures are verified |

### V15.2 — Secure Architecture

| ID | Level | Requirement |
|----|-------|------------|
| V15.2.1 | L1 | Application components run with minimum required privileges |
| V15.2.2 | L2 | Security architecture review is performed for significant changes |
| V15.2.3 | L2 | Threat modeling is integrated into the design process |
| V15.2.4 | L3 | Component isolation (containers, sandboxes) limits blast radius |
| V15.2.5 | L3 | Memory-safe languages are preferred for new security-critical components |

### V15.3 — Build Security

| ID | Level | Requirement |
|----|-------|------------|
| V15.3.1 | L1 | Build pipelines use version-controlled, reviewed configuration |
| V15.3.2 | L2 | Build environments are ephemeral (destroyed after each build) |
| V15.3.3 | L2 | Build artifacts are signed |
| V15.3.4 | L3 | Reproducible builds are supported |

## Verification Methods

- Dependency scanning results review (npm audit, pip-audit, trivy)
- SBOM completeness audit
- Threat model review
- Build pipeline permission and configuration audit
- Privilege audit for running services
