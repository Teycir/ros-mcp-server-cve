# ROS-MCP-03

- **CVSS 3.1:** 9.1 — CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H
- **CWE:** CWE-306
- **Affected:** ros_mcp/main.py (FastMCP run); docs/install/http-transport.md
- **Product:** robotmcp/ros-mcp-server (PyPI ros-mcp) 3.0.1..3.1.2; verified v3.1.2 (`476591ac058f58cae810cc775e50b51f8d3d757c`); HTTP transport with no auth from 3.0.1

## Description
No auth on streamable-http; initialize 200 + session; 31 tools incl. actuation. Docs recommend 0.0.0.0. No Host/Origin check.

## PoC
```
Unauthenticated initialize -> HTTP 200 + mcp-session-id; publish_once reachable.
```

## Fix
Require bearer/mTLS; validate Host/Origin; block non-loopback bind without auth.

## Evidence
`evidence/` in this repository; hashes in `evidence/SHA256SUMS.txt`.
