# ROS-MCP-01

- **CVSS 3.1:** 5.3 — CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N
- **CWE:** CWE-22
- **Affected:** ros_mcp/utils/config_utils.py:20; ros_mcp/tools/robot_config.py
- **Product:** robotmcp/ros-mcp-server (PyPI ros-mcp) 3.0.1..3.1.2; verified v3.1.2 (`476591ac058f58cae810cc775e50b51f8d3d757c`); tool absent before 3.0.1

## Description
`Path(specs_dir) / f"{robot_name}.yaml"` with unsanitised name; absolute/`..` escapes specs dir. Tool returns parsed `type`/`prompts`.

## PoC
```
tools/call get_verified_robot_spec {"name":"../../../../../../tmp/rosmcp_secret/SECRET"} -> FLAG{path_traversal_yaml_read}
```

## Fix
Confine resolved path to specs dir; reject separators.

## Evidence
`evidence/` in this repository; hashes in `evidence/SHA256SUMS.txt`.
