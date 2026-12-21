# Security Policy

This repository is a **teaching / demonstration project**. The `app/` service
(ShopLite) is *intentionally vulnerable* (SQL injection, XSS, path traversal,
outdated dependencies) so the pipeline has real issues to detect. Do not deploy
it to a public network.

The pipeline code itself (`devsecops/`, `policies/`, `.github/workflows/`) should
be secure. If you find a problem in it, please open a private security advisory
(Security tab -> Report a vulnerability) instead of a public issue.
