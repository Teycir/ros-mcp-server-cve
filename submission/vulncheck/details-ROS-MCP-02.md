# ROS-MCP-02

- **CVSS 3.1:** 5.3 — CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N
- **CWE:** CWE-73
- **Affected:** ros_mcp/tools/images.py view_saved_image
- **Product:** robotmcp/ros-mcp-server (PyPI ros-mcp) 3.1.0..3.1.2; verified v3.1.2 (`476591ac058f58cae810cc775e50b51f8d3d757c`); tool first appears in 3.1.0
- **Status:** conditional; not submitted. The behavior and evidence are published; whether to disclose it and request a CVE is VulnCheck's decision

## Description
Opens caller-supplied path with PIL and returns base64 ImageContent; no base-dir check.
Intended use is re-viewing images the server saved (docstring default `./camera/received_image.jpeg`),
so the finding is conditional on that folder being the security boundary.

## PoC
```
view_saved_image("/tmp/rosmcp_secret/shot.png") -> 844-byte base64, isError=False
```

## Fix
Confine to a media directory; reject absolute/.. paths.

## Evidence
`evidence/` in this repository; hashes in `evidence/SHA256SUMS.txt`.
