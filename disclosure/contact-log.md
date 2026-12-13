# Disclosure contact log

| UTC | Action | Result |
|---|---|---|
| 2026-12-13T19:08:02Z | Pack assembled from live audit (`476591ac`) | — |
| — | Vendor contact | **Not sent** |
| 2026-12-13 | Pack published publicly (GitHub `Teycir/ros-mcp-server-cve`) | Vendor not contacted first |
| 2026-12-13T21:09:10Z | First contact email sent from Proton to `rohit@contoro.com` and `stefano@contoro.com` | Sent; no reply yet (Message-ID in the saved file) |
| 2026-12-13 | CVE request 1 submitted to VulnCheck (ROS-MCP-03) | Case ID `e89ce73e-f6b0-4241-ad14-487c5ea33ba5` |
| 2026-12-13 | CVE request 2 submitted to VulnCheck (ROS-MCP-01) | Case ID `e95454c7-0c16-4e5a-8b4e-830080a67f0f` |

Saved message: [email_20261213T210910Z_to-maintainers.eml](email_20261213T210910Z_to-maintainers.eml)
(sha256 `60f2d19c0e4156b8b1db273e1bd8b53aefe8891eaa8d131e2db868ba7ea7c1a6`).

## Target contacts (to use)

- GitHub: https://github.com/robotmcp/ros-mcp-server (no SECURITY.md at audit time)
- GitHub private vulnerability reporting: use the repo Security tab → "Report a vulnerability" (if enabled)
- Maintainer identity: see repo commit history / PyPI `ros-mcp` metadata

## Planned sequence

1. Open a GitHub private security advisory (or email maintainers) with `cve-submission/advisory.md`.
2. Request CVE via the project's CNA; if none, submit to VulnCheck/MITRE CNA-LR.
3. No fixed embargo proposed — defer timing to vendor/CNA.

## Notes

- No CVE assigned.
- The pack was published publicly on 2026-12-13 before vendor contact. The earlier plan
  was to keep it private until vendor acknowledgement; the owner changed that decision.
