# Security policy

Please report vulnerabilities privately through GitHub: **Security -> Report a vulnerability** on this repository. Do not open a public issue for them.

Running this project:

- The server runs SQL for an MCP client, behind a SQL guard, scoped principals and read-only transactions. Connect it with a database role that has only the privileges the client should have, and keep auth tokens and DSNs out of source control.
- Secrets (API keys, DSNs, tokens) belong in environment variables, never in the repository. CodeQL and Dependabot are enabled on this repository.
