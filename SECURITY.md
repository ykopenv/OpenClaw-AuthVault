# Security

## Do not commit runtime data

AuthVault stores keys and encrypted vault data under the data directory (by default `./.data/`).

Do not commit any of the following:

- `.data/`
- `zig-out/`
- `.zig-cache/` / `zig-cache/`
- `authvault.sock`

If you accidentally published any of these files, assume the secrets are compromised and rotate them.

## Reporting

Please open a GitHub issue with minimal reproduction steps and without including any real secrets.
