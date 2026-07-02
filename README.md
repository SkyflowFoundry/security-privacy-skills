# security-privacy-skills

A [Claude Code plugin](https://docs.claude.com/en/docs/claude-code/plugins) packaging a collection of security and privacy skills.

## Skills

- **[owasp-ai-risks-and-mitigations-2026](skills/owasp-ai-risks-and-mitigations-2026/SKILL.md)** — Assess and remediate all 21 OWASP GenAI data-security risks (DSGAI 2026). Covers data protection, agent & pipeline security, and governance compliance with tiered mitigations, a 6-step assessment workflow, and regulatory mapping for GDPR, HIPAA, CCPA, the EU AI Act, and the Colorado AI Act.

- **[owasp-web-security-risks-2025](skills/owasp-web-security-risks-2025/SKILL.md)** — Assess and remediate OWASP Top 10:2025 web application security risks. Covers broken access control, security misconfiguration, supply chain failures, cryptographic failures, injection, insecure design, authentication failures, integrity failures, logging gaps, and exception handling — with prevention guidance, CWE mappings, and regulatory mapping for GDPR, HIPAA, PCI DSS, and SOC 2.

- **[owasp-api-security-risks-2023](skills/owasp-api-security-risks-2023/SKILL.md)** — Assess and remediate OWASP API Security Top 10:2023 risks. Covers broken object-level and function-level authorization (BOLA/BFLA), authentication, resource consumption, SSRF, inventory management, and unsafe API consumption — with prevention guidance, example attack scenarios, and regulatory mapping.

- **[owasp-asvs-security-verification-2025](skills/owasp-asvs-security-verification-2025/SKILL.md)** — Generate security verification checklists from OWASP ASVS 5.0. Covers 17 chapters and ~350 testable requirements across three verification levels (L1/L2/L3) — encoding, validation, frontend security, APIs, file handling, authentication, sessions, authorization, tokens, OAuth/OIDC, cryptography, secure communication, configuration, data protection, secure coding, logging, and WebRTC.

## Installation

Add this plugin to Claude Code via a marketplace or by pointing at this repository directly:

```
/plugin install SkyflowFoundry/security-privacy-skills
```

Once installed, Claude will invoke the relevant skill automatically when a conversation matches its description. You can also invoke a skill explicitly — for example:

> Run an OWASP GenAI data security assessment on my RAG pipeline.
> Review my API for OWASP Top 10 risks.
> Generate an ASVS L2 checklist for my authentication system.

## Repository layout

```
.
├── .claude-plugin/
│   └── plugin.json         # Plugin manifest
└── skills/
    ├── owasp-ai-risks-and-mitigations-2026/
    │   ├── SKILL.md        # Skill entry point
    │   └── references/     # Per-risk reference material (DSGAI01–21)
    ├── owasp-web-security-risks-2025/
    │   ├── SKILL.md        # OWASP Top 10:2025
    │   └── references/     # Per-risk reference material (A01–A10)
    ├── owasp-api-security-risks-2023/
    │   ├── SKILL.md        # OWASP API Security Top 10:2023
    │   └── references/     # Per-risk reference material (API1–API10)
    └── owasp-asvs-security-verification-2025/
        ├── SKILL.md        # OWASP ASVS 5.0
        └── references/     # Per-chapter reference material (V01–V17)
```

## Contributing

New security and privacy skills are welcome. Drop a new skill under `skills/<skill-name>/` with a `SKILL.md` that follows the [Claude Code skill format](https://docs.claude.com/en/docs/claude-code/skills) and open a PR.

## License

This project is licensed under the [Creative Commons Attribution-ShareAlike 4.0 International License (CC BY-SA 4.0)](LICENSE), matching the license of the upstream OWASP GenAI source documents it is derived from.
