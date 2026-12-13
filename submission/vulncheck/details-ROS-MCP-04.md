# ROS-MCP-04

- **CVSS 3.1:** not scored (research lead; port-state disclosure is low impact)
- **CWE:** CWE-918
- **Affected:** ros_mcp/tools/connection.py; ros_mcp/utils/network_utils.py
- **Product:** robotmcp/ros-mcp-server (PyPI ros-mcp) 3.1.0..3.1.2; verified v3.1.2 (`476591ac058f58cae810cc775e50b51f8d3d757c`); research lead, not an independent CVE claim

## Description
Arbitrary ip:port ping + TCP probe; arbitrary WS target; no allowlist. Connecting to
user-chosen robot addresses is intended functionality, so this is a research lead: the 5.3
score covers only the unauthenticated port-state disclosure.

## PoC
```
ping_robots 127.0.0.1:9010 open, :22/:1 closed
```

## Fix
Allowlist subnets; deny loopback/link-local/RFC1918; socket connect with timeout.

## Evidence
`evidence/` in this repository; hashes in `evidence/SHA256SUMS.txt`.
