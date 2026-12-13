# MITRE CNA-LR / CVE request — form answers (draft)

- **Product:** robotmcp/ros-mcp-server (PyPI `ros-mcp`)
- **Version:** 3.1.2 (verified). Per finding: 01 and 03 from 3.0.1; 02 and 04 from 3.1.0. Tags before 3.0.1 not tested.
- **Vendor:** robotmcp (GitHub org)
- **Vulnerability type (submitted claims):** Path traversal (CWE-22); Missing authentication for critical function (CWE-306)
- **Conditional, not submitted:** arbitrary image read in `view_saved_image` (CWE-73) — behavior proven, but the saved-image folder boundary is not documented. It is published in the pack; disclosure and the CVE request are left to VulnCheck
- **Not submitted:** SSRF (CWE-918) — research lead only; arbitrary robot connectivity is intended functionality
- **Root cause (submitted):** unsanitised `robot_name` in `config_utils.load_robot_config`; FastMCP started without auth.
- **Root cause (conditional/lead):** unsanitised `image_path` in `view_saved_image`; unrestricted `ip:port` in `ping_robots`/`connect_to_robot`.
- **Impact:** arbitrary `*.yaml` disclosure (type/prompts fields); unauthenticated ROS command publication to the configured rosbridge (physical motion depends on the robot's topics/controllers).
- **Attack vector:** network (HTTP transport) or local MCP client / prompt-injected agent.
- **Affected component (submitted):** `ros_mcp/utils/config_utils.py`, `ros_mcp/main.py`
- **Reproducible:** yes — PoCs in `cve-submission/pocs/`, evidence in `evidence/`.
- **References:** this repo; upstream `476591ac058f58cae810cc775e50b51f8d3d757c`
- **Credit:** teycirb
- **Disclosure:** coordinated, timing deferred to vendor/CNA.
- **Note:** ROS-MCP-04 is a research lead (connecting to user-chosen robot addresses is intended functionality); it is not submitted as an independent CVE and is not scored. Only unauthenticated port-state disclosure was demonstrated.
