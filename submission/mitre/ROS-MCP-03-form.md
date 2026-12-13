# CVE request — ROS-MCP-03: unauthenticated ROS command publication

Submit this request on its own. ROS-MCP-01 is a separate request. This is the
stronger of the two findings.

| Field | Value |
|---|---|
| Product | robotmcp/ros-mcp-server (PyPI `ros-mcp`) |
| Vendor | robotmcp (GitHub org) |
| Affected versions | 3.0.1 through 3.1.2 |
| Verified version | 3.1.2 (`v3.1.2` = `476591ac058f58cae810cc775e50b51f8d3d757c`) |
| CWE | CWE-306 (Missing Authentication for Critical Function) |
| CVSS 3.1 | 9.1 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H` |
| Attack vector | Network, with the documented `--host 0.0.0.0` |
| Authentication | Not required |
| User interaction | Not required |

The 9.1 score applies to the network-exposed deployment the project documents.
The default bind is `127.0.0.1`, which limits reach. The availability component is
explained under Impact.

## Description

`ros_mcp/main.py` starts FastMCP with no `auth=` and no Host/Origin validation. A
Streamable-HTTP `initialize` POST with no credentials returns HTTP 200 and an
`mcp-session-id`. `tools/list` then returns 31 tools, including `publish_once`,
`publish_for_durations`, `call_service`, `send_action_goal`, `set_parameter` and
`delete_parameter`. `docs/install/http-transport.md` recommends `--host 0.0.0.0`
for remote use and does not mention authentication.

## Root cause

- `ros_mcp/main.py` — `mcp.run(transport="streamable-http")` with no `auth=`
- `docs/install/http-transport.md` — documents `--host 0.0.0.0` without auth guidance

## Impact

An unauthenticated network caller can publish arbitrary ROS messages and invoke
exposed services and actions. This can enable unauthorized robot control, depending
on the connected robot's configuration. Proven on the wire: a `publish` frame for
`/cmd_vel` (linear.x = 0.42) reached a rosbridge endpoint. Physical motion was not
demonstrated; there was no robot in the test setup.

Integrity is High because any topic or service call is accepted. Availability is High
because the same access reaches every topic the connected controller subscribes to,
can overwrite or delete parameters, and can call services that start, stop or re-target
motion. CVSS Availability here is loss of the robot control function. Physical
consequences depend on the deployment; the 9.1 score is provisional on that basis.
A controller shutdown was not demonstrated. If a CNA judges the availability impact
insufficiently established, the A:N vector scores 7.1.

No direct confidentiality impact.

## Reproduction

1. One command, from this pack: `./reproduce.sh` — fetches 3.1.2, starts a stand-in
   rosbridge, and prints 8 checks, including the unauthenticated session and the
   captured `/cmd_vel` frame. Exit 0 = pass.
2. Manual:
   - `python3 server.py --transport streamable-http --host 0.0.0.0 --port 9010`
   - send an `initialize` POST with no auth header (curl example in
     `cve-submission/report_20261213_190802.md`); observe `HTTP 200` and
     `mcp-session-id`
   - use that session to call `publish_once` on `/cmd_vel`

## Evidence

- `evidence/01_unauth_initialize.txt` — raw HTTP 200 and session id
- `evidence/02_tools_list.txt` — 31 tools
- `evidence/e2e_20261213T203054Z_chain.json` and `_rosbridge_received.jsonl` — chain and wire frame
- `evidence/09_docs_http_0.0.0.0.txt` — docs recommending `0.0.0.0`
- `evidence/10_source_main_pyproject.txt` — no auth in `run()`

## Suggested fix

- Require a bearer token (FastMCP `auth=`) or mTLS for streamable-http. Refuse to start
  on a non-loopback host without one.
- Validate `Host` and `Origin` to stop DNS rebinding.
- Keep `127.0.0.1` as the default; warn on `0.0.0.0`.
- Optionally require confirmation for actuation tools.

## References

- https://cwe.mitre.org/data/definitions/306.html
- https://modelcontextprotocol.io/specification/2025-06-18/basic/security_best_practices

## Credit and disclosure

Credit: teycirb. Coordinated disclosure; timing deferred to the vendor/CNA. No CVE assigned.
