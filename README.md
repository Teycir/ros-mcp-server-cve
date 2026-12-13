# ros-mcp-server-cve — ROS-MCP-01..04 proof pack

CVE submission pack for four findings in
[robotmcp/ros-mcp-server](https://github.com/robotmcp/ros-mcp-server) (PyPI `ros-mcp`),
audited at `main` = `v3.1.2` tag (`476591ac058f58cae810cc775e50b51f8d3d757c`, 2026-09-23) — two claimed vulnerabilities (01, 03), one held finding (02) and one research lead (04). Reproduced end-to-end against a
live instance started with the flags from the project docs
(`--transport streamable-http --host 0.0.0.0`; port `9010` instead of the docs' `9000`).

## Contents

- [Timeline](#timeline)
- [Vulnerabilities found](#vulnerabilities-found)
- [The bugs, simply](#the-bugs-simply)
- [Attack path](#attack-path)
- [Potential harm](#potential-harm)
- [Affected](#affected)
- [Severity](#severity)
- [What is proven](#what-is-proven)
- [Repo layout](#repo-layout)
- [Reproduce](#reproduce)
- [Disclosure status](#disclosure-status)
- [Evidence](#evidence)
- [License](#license)

## Timeline

| UTC | Event | Proof |
|---|---|---|
| 2026-12-13T19:08:02Z | Source review of `main` == `v3.1.2` (`476591ac`) | [report](cve-submission/report_20261213_190802.md) |
| 2026-12-13T19:06:13Z | Unauthenticated `initialize` accepted, session id issued, 31 tools enumerable | [evidence/01](evidence/01_unauth_initialize.txt) · [evidence/02](evidence/02_tools_list.txt) |
| 2026-12-13T19:08:10Z | Path traversal returns YAML outside `robot_specifications/` (`FLAG{path_traversal_yaml_read}`) | [evidence/03](evidence/03_traversal_flag.txt) |
| 2026-12-13T19:08:12Z | Arbitrary local image returned as base64 `ImageContent` | [evidence/04](evidence/04_image_read.txt) |
| 2026-12-13T19:08:20Z | `ping_robots` internal port scan (9010 open, 22/1 closed) | [evidence/05](evidence/05_ping_robots_portscan.json) |
| 2026-12-13T20:06:32Z | Full chain re-run on the unmodified `v3.1.2` tree in a clean venv (`fastmcp 2.14.7`, matches `>=2.11.3,<3`): 8/8 checks pass, real `publish` frame captured at a test rosbridge | [e2e summary](evidence/e2e_20261213T200632Z_SUMMARY.json) |
| 2026-12-13T20:30:54Z | Fresh one-command run: `.repro/src` from the PyPI sdist, locked deps, 8/8 checks pass | [e2e summary](evidence/e2e_20261213T203054Z_SUMMARY.json) |
| 2026-12-13T20:55:35Z | Reproducer re-run; records sdist SHA256 `612c89c5…` (matches PyPI) and keeps every artifact; 8/8 checks pass | [e2e summary](evidence/e2e_20261213T205535Z_SUMMARY.json) · [sdist hash](evidence/e2e_20261213T205535Z_sdist.sha256) |
| 2026-12-13T21:09:10Z | Vendor contact: first report email sent from Proton to the two maintainers | [email](disclosure/email_20261213T210910Z_to-maintainers.eml) |
| 2026-12-13 | Two CVE requests submitted to VulnCheck: ROS-MCP-03 case `e89ce73e-f6b0-4241-ad14-487c5ea33ba5`, ROS-MCP-01 case `e95454c7-0c16-4e5a-8b4e-830080a67f0f` | [VulnCheck timeline](submission/vulncheck/timeline.md) |


## Vulnerabilities found

| ID | Vulnerability | Severity | CVSS 3.1 | CWE | Status |
|---|---|---|---|---|---|
| ROS-MCP-01 | Path traversal in `get_verified_robot_spec` → arbitrary `*.yaml` read | Medium | 5.3 `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | CWE-22 | Verified |
| ROS-MCP-02 | Arbitrary local image read in `view_saved_image` → exfil to LLM | Medium | 5.3 `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | CWE-73 | Conditional, not submitted‡ |
| ROS-MCP-03 | Unauthenticated HTTP transport → ROS command publication (actuation-capable) | Critical* | 9.1 `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H` | CWE-306 | Verified |
| ROS-MCP-04 | `ping_robots`/`connect_to_robot` internal scan + WS SSRF | — | — (not scored) | CWE-918 | Research lead† |

\* 9.1 assumes the documented `--host 0.0.0.0`; default bind is `127.0.0.1` (DNS rebinding is possible in theory, not demonstrated).

† ROS-MCP-04 is a research lead, not an independent CVE claim: connecting to user-chosen robot addresses is intended functionality. Port-state disclosure is low impact; it is not scored here.

‡ ROS-MCP-02 is conditional: the tool's intended use is re-viewing images the server saved (default `./camera/received_image.jpeg`), but no confinement rule is documented, so the boundary needs confirmation. It is not part of the two CVE requests. The pack publishes the behavior and its evidence so a reviewer can judge it. Whether to disclose it and to request a CVE is the decision of VulnCheck, not a claim made here.

## The bugs, simply

1. **Traversal.** The robot-spec loader does `Path(specs_dir) / f"{robot_name}.yaml"` with little sanitisation. A caller supplies `../../../../etc/foo`, and the server reads a YAML file outside its specs folder.
2. **Image read.** `view_saved_image` opens any path the caller gives it and returns the image bytes to the AI client.
3. **No auth.** The HTTP transport has no token, no Origin/Host check. Anyone who can reach the port can publish arbitrary ROS messages and invoke exposed services and actions. This can enable unauthorized robot control, depending on the connected robot's configuration.
4. **SSRF / scan.** `ping_robots` will ping and TCP-probe any `ip:port`, and `connect_to_robot` points the WebSocket client at any endpoint.

## Attack path

```text
MCP HTTP client (no auth)
  -> tools/call get_verified_robot_spec("../../../../tmp/secret/SECRET")
      -> config_utils.load_robot_config -> Path(specs_dir)/name.yaml
      -> host YAML outside specs dir returned to the LLM

  -> tools/call view_saved_image("/home/user/Pictures/x.png")
      -> PIL.Image.open(path) -> base64 ImageContent -> LLM

  -> tools/call ping_robots([{ip:127.0.0.1, port:22}, ...])
      -> subprocess ping + TCP connect -> internal port state

  -> tools/call publish_once("/cmd_vel", Twist) / call_service(...)
      -> rosbridge -> ROS command publication (no credentials)
      -> physical motion only if the connected robot's topics/controllers act on it
```

## Potential harm

- **Confidentiality:** host YAML (`type`/`prompts` fields) and arbitrary image files disclosed to the MCP caller/LLM.
- **Integrity / control:** unauthenticated publication of ROS commands (topics, service calls, parameter deletion, action goals). Physical effects depend on the connected robot's configuration; they were not demonstrated.
- **Recon:** internal network/port enumeration from the robot host; SSRF to internal WebSocket services.
- **Exposed deployments:** teams following `docs/install/http-transport.md` (`--host 0.0.0.0`) and agents exposed to untrusted ROS topic data (indirect prompt injection).

## Affected

- `robotmcp/ros-mcp-server` (PyPI `ros-mcp`) `v3.1.2` = `main` `476591ac058f58cae810cc775e50b51f8d3d757c`; fully reproduced.
- Per-finding ranges, from reading every PyPI release:
  - ROS-MCP-01 (traversal): `3.0.1 .. 3.1.2` — the tool appears in 3.0.1; the vulnerable line is older but no tool exposes it.
  - ROS-MCP-02 (image read): `3.1.0 .. 3.1.2` — `view_saved_image` first appears in 3.1.0.
  - ROS-MCP-03 (no auth): `3.0.1 .. 3.1.2` — HTTP transport with no `auth=` from 3.0.1.
  - ROS-MCP-04 (scan): `3.1.0 .. 3.1.2` — `ping_robots` from 3.1.0; `connect_to_robot` from 3.0.1.
- Git tags before 3.0.1 were not tested; `3.0.0` is not a PyPI release.
- No upstream fix recorded at audit time.

## Severity

- ROS-MCP-01/02 — **Medium 5.3** (confidentiality only).
- ROS-MCP-04 — **not scored.** Research lead: unauthenticated port-state disclosure only; not claimed as an independent SSRF CVE.
- ROS-MCP-03 — **Critical 9.1** when network-exposed (`AV:N`); localhost default reduces practical exposure. A:H is provisional: a controller shutdown was not demonstrated. If a CNA judges availability impact insufficiently established, `A:N` gives 7.1.
- DNS rebinding against the default localhost bind is possible in theory (no Host/Origin check) but has no PoC here; it is not claimed as a confirmed path.

## What is proven

- Path traversal read of `/tmp/rosmcp_secret/SECRET.yaml` → `FLAG{path_traversal_yaml_read}`.
- Arbitrary image `/tmp/rosmcp_secret/shot.png` returned as 844-byte base64 JPEG (behavior verified; the intended saved-image boundary is not documented).
- Unauthenticated `initialize` → `HTTP 200` + `mcp-session-id`; `tools/list` returns 31 tools; `publish_once` reaches the actuation code path.
- `ping_robots` distinguishes open (9010) from closed (22, 1) ports on `127.0.0.1`.
- Live end-to-end re-run at `20:06:32Z` in a clean venv (`fastmcp 2.14.7`, within `>=2.11.3,<3`; `mcp 1.30.0`) against the audited source tree (`ros_mcp` imported from the tree, not from a wheel): unauthenticated `initialize` → 200, traversal flag, image bytes, port scan, and a real `{"op":"publish","topic":"/cmd_vel"}` frame received by a test rosbridge — 8/8 checks in [e2e summary](evidence/e2e_20261213T200632Z_SUMMARY.json), dependency list in [deps.txt](evidence/e2e_20261213T200632Z_deps.txt), rerunnable with [pocs/e2e_proof.py](cve-submission/pocs/e2e_proof.py).

## Repo layout

```text
ros-mcp-server-cve/
├── README.md
├── reproduce.sh              # one command: v3.1.2 + full chain + 8 checks
├── advisory.json
├── LICENSE
├── cve-submission/
│   ├── advisory.md
│   ├── verify_sdist_provenance.py  # sdist vs commit blob comparison
│   ├── attack-path-simple.md
│   ├── attacker-cost.md
│   ├── range-verification.txt
│   ├── requirements.lock.txt
│   ├── MANIFEST.txt
│   ├── report_20261213_190802.md
│   ├── disclosures/
│   │   ├── ROS-MCP-01.md    # standalone disclosure texts
│   │   └── ROS-MCP-03.md
│   └── pocs/
│       ├── poc_mcp_client.py
│       ├── poc_ping_scan.py
│       └── e2e_proof.py         # full chain incl. fake rosbridge, all findings
├── evidence/                 # verbatim live proof + SHA256SUMS
├── disclosure/
│   ├── contact-log.md
│   └── email_20261213T210910Z_to-maintainers.eml  # first contact, saved verbatim
├── submission/
│   ├── mitre/form-answers.md
│   └── vulncheck/
├── SHA256SUMS.txt
```

## Reproduce

One command, about a minute, no ROS install and no robot:

```bash
./reproduce.sh
```

It fetches upstream `v3.1.2` into `.repro/src` (git clone, or the PyPI sdist when
GitHub is unreachable; the tag is then checked with `ls-remote`. If `ls-remote`
fails, the sdist is accepted on its `pyproject.toml` version only and is **not**
verified against the commit), starts the
server the way the docs do
(`--transport streamable-http --host 0.0.0.0 --port 9010`), and runs the full
chain against a stand-in rosbridge. It prints the 8 checks and exits 0 only if
all pass. Evidence lands in `.repro/evidence/`.

Needs: Python 3.10+, `git`, `uv`, `timeout` (coreutils), network on the first run.
The script installs the exact versions from
[`cve-submission/requirements.lock.txt`](cve-submission/requirements.lock.txt)
(resolved 2026-12-13, FastMCP 2.14.7). Versions are exact; package hashes are not
pinned, so a rebuild trusts the index. The script checks the FastMCP major version and
writes `deps.txt` next to the evidence.

Verified fresh run: `rm -rf .repro; env -u ROS_MCP_SRC ./reproduce.sh` → 8/8 PASS from
`.repro/src` ([summary](evidence/e2e_20261213T203054Z_SUMMARY.json)). The same script
records the sdist SHA256 when it uses the PyPI fallback. The latest run
(`e2e_20261213T205535Z_*`) keeps the full artifact set, and its sdist hash
`612c89c5…` equals the PyPI record.

The sdist is not assumed to equal the git tag. All 39 packaged source files were
compared to the commit tree by git blob hash and match (`0` differ, `8` build artifacts):
[`evidence/sdist_provenance_20261213.txt`](evidence/sdist_provenance_20261213.txt),
made by [`cve-submission/verify_sdist_provenance.py`](cve-submission/verify_sdist_provenance.py).
Options:

- `ROS_MCP_SRC=/path/to/v3.1.2 ./reproduce.sh` — use a local checkout (offline).
- `PYTHON=/path/to/python ./reproduce.sh` — skip the venv (deps are then not pinned).
- `REPRO_DIR=/tmp/repro ./reproduce.sh` — keep the work dir elsewhere.

Manual, against an instance you start yourself:

```bash
uvx --from ros-mcp==3.1.2 ros-mcp --transport streamable-http --host 0.0.0.0 --port 9010 &
python3 cve-submission/pocs/poc_mcp_client.py http://127.0.0.1:9010/mcp
python3 cve-submission/pocs/poc_ping_scan.py http://127.0.0.1:9010/mcp
ROS_MCP_SRC=/path/to/ros-mcp-server python3 cve-submission/pocs/e2e_proof.py
```

## Disclosure status

Published publicly on 2026-12-13. Vendor contacted on 2026-12-13T21:09:10Z. No CVE
assigned. No fixed version recorded. See [disclosure/contact-log.md](disclosure/contact-log.md).

ROS-MCP-01 and ROS-MCP-03 are submitted to VulnCheck as cases `e95454c7…` and
`e89ce73e…`. ROS-MCP-02 stays conditional: the behavior and evidence are published,
and whether to disclose it and to request a CVE is left to VulnCheck.

## Evidence

- [`evidence/01_unauth_initialize.txt`](evidence/01_unauth_initialize.txt) — raw HTTP 200 + session id
- [`evidence/03_traversal_flag.txt`](evidence/03_traversal_flag.txt) — traversal marker
- [`evidence/04_image_read.txt`](evidence/04_image_read.txt) — image exfil result
- [`evidence/05_ping_robots_portscan.json`](evidence/05_ping_robots_portscan.json) — port scan
- [`evidence/07..10`](evidence/) — vulnerable source + docs with line numbers
- [`evidence/e2e_20261213T200632Z_*`](evidence/) — clean-venv full-chain re-run: raw 200, chain.json, server log, rosbridge frames, SUMMARY (8/8 PASS), deps.txt
- [`evidence/e2e_20261213T203054Z_*`](evidence/) — fresh one-command run from `.repro/src` (PyPI sdist path, lockfile): 8/8 PASS
- [`evidence/e2e_20261213T205535Z_*`](evidence/) — complete latest run: SUMMARY (8/8), chain, server log, rosbridge frames, raw init, deps, sdist hash, run log
- [`evidence/sdist_provenance_20261213.txt`](evidence/sdist_provenance_20261213.txt) — sdist SHA256, PyPI metadata, tag-to-commit, and a per-file git blob comparison with the commit
- [`evidence/SHA256SUMS.txt`](evidence/SHA256SUMS.txt)

## License

MIT (this pack). Upstream project is Apache-2.0.
