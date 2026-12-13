#!/usr/bin/env bash
# One-command proof for ROS-MCP-01..04.
# Fetches v3.1.2 (git tag -> commit 476591ac, or the PyPI sdist when the clone
# fails), installs the exact dependency set from
# cve-submission/requirements.lock.txt, runs the full chain against a stand-in
# rosbridge, prints 8 checks. Exit 0 = all pass.
#
# Needs: python3, git, uv, timeout (coreutils), network on the first run.
#
#   ./reproduce.sh                                  # fetch source, locked venv
#   ROS_MCP_SRC=/path/to/v3.1.2 ./reproduce.sh      # use a local checkout
#   PYTHON=/path/to/python ./reproduce.sh           # skip venv (deps unpinned)
#   REPRO_DIR=/tmp/repro E2E_OUT=/tmp/out ./reproduce.sh
set -euo pipefail

PACK=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
WORK=${REPRO_DIR:-$PACK/.repro}
TAG=v3.1.2
COMMIT=476591ac058f58cae810cc775e50b51f8d3d757c
SRC=${ROS_MCP_SRC:-$WORK/src}
OUT=${E2E_OUT:-$WORK/evidence}
UPSTREAM=https://github.com/robotmcp/ros-mcp-server

need() { command -v "$1" >/dev/null 2>&1 || { echo "missing: $1" >&2; exit 1; }; }
# The server is either server.py (git tree) or ros_mcp/main.py (sdist).
has_server() { [ -f "$SRC/server.py" ] || [ -f "$SRC/ros_mcp/main.py" ]; }

mkdir -p "$WORK" "$OUT"
export E2E_OUT="$OUT"

# 1. The two ports the proof uses must be free.
busy=$(python3 - <<'PY'
import socket
for p in (9010, 9090):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("0.0.0.0", p))
    except OSError:
        print(p)
    finally:
        s.close()
PY
)
if [ -n "$busy" ]; then
    echo "port(s) in use: $busy — stop those processes and retry" >&2
    exit 1
fi

# 2. Get the source. Clone when possible; fall back to the PyPI sdist.
if has_server; then
    :
elif [ -z "${ROS_MCP_SRC:-}" ]; then
    need git
    echo "cloning $TAG ..."
    if ! GIT_TERMINAL_PROMPT=0 timeout 90 git clone -q --depth 1 --branch "$TAG" \
        "$UPSTREAM" "$SRC"; then
        echo "git clone failed; using the PyPI sdist for $TAG ..."
        rm -rf "$SRC" "$WORK/dl"
        mkdir -p "$WORK/dl"
        python3 -m pip download -q --no-deps --no-binary :all: \
            -d "$WORK/dl" "ros-mcp==$TAG" || {
            echo "cannot fetch $TAG (need git or PyPI access)" >&2
            exit 1
        }
        tb=$(ls "$WORK"/dl/*.tar.gz 2>/dev/null | head -1)
        [ -n "$tb" ] || { echo "sdist download produced no tarball" >&2; exit 1; }
        mkdir -p "$SRC"
        # Extract only plain files that stay inside $SRC (no absolute paths, no ..,
        # no links). Same rule as cve-submission/verify_sdist_provenance.py.
        python3 - "$tb" "$SRC" <<'PY'
import os, sys, tarfile
archive, dest = sys.argv[1], sys.argv[2]
base = os.path.realpath(dest)
files = 0
with tarfile.open(archive) as tf:
    for m in tf.getmembers():
        rel = m.name.split("/", 1)[1] if "/" in m.name else ""
        if not rel:
            continue
        target = os.path.realpath(os.path.join(base, rel))
        if target != base and not target.startswith(base + os.sep):
            sys.exit("unsafe path in sdist: " + m.name)
        if m.issym() or m.islnk():
            sys.exit("unexpected link in sdist: " + m.name)
        if m.isdir():
            os.makedirs(target, exist_ok=True)
        elif m.isfile():
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with tf.extractfile(m) as src, open(target, "wb") as out:
                out.write(src.read())
            files += 1
        else:
            sys.exit("unexpected member type in sdist: " + m.name)
if not files:
    sys.exit("sdist extraction produced no files")
PY
        # Record the artifact hash; compare it with the PyPI JSON record.
        ( cd "$WORK/dl" && sha256sum "$(basename "$tb")" ) > "$OUT/sdist.sha256"
        echo "sdist sha256: $(awk '{print $1}' "$OUT/sdist.sha256") (see https://pypi.org/pypi/ros-mcp/$TAG/json)"
    fi
fi
has_server || { echo "no server in $SRC — set ROS_MCP_SRC" >&2; exit 1; }

# 3. Verify the source: exact commit when .git exists; otherwise the PyPI
#    version plus the tag-to-commit mapping from ls-remote. Without ls-remote
#    the sdist is NOT verified against the upstream commit: it is accepted on
#    its pyproject version only, and the log says so.
if [ -d "$SRC/.git" ]; then
    head=$(git -C "$SRC" rev-parse HEAD)
    if [ "$head" != "$COMMIT" ]; then
        echo "source HEAD is $head, expected $COMMIT" >&2
        exit 1
    fi
else
    grep -q '^version = "3.1.2"' "$SRC/pyproject.toml" 2>/dev/null || {
        echo "cannot verify $SRC: no .git and pyproject version is not 3.1.2" >&2
        exit 1
    }
    tagsha=$(GIT_TERMINAL_PROMPT=0 git ls-remote --tags "$UPSTREAM" "refs/tags/$TAG" 2>/dev/null | awk 'NR==1 {print $1}')
    if [ -n "$tagsha" ] && [ "$tagsha" != "$COMMIT" ]; then
        echo "tag $TAG is $tagsha, expected $COMMIT" >&2
        exit 1
    fi
    if [ -n "$tagsha" ]; then
        echo "warning: no .git (sdist); tag $TAG -> $tagsha, pyproject 3.1.2"
    else
        echo "warning: no .git (sdist); pyproject 3.1.2 only, NOT verified against commit $COMMIT (ls-remote unavailable)"
    fi
fi

# The proof must use this tree, not a path baked into the script.
export ROS_MCP_SRC="$SRC"
echo "source: $SRC"

# 4. Clean venv with the exact lockfile. PYTHON skips this.
if [ -n "${PYTHON:-}" ]; then
    PY=$PYTHON
    echo "warning: PYTHON is set — dependency versions are not pinned"
else
    need uv
    if [ ! -x "$WORK/venv/bin/python" ]; then
        uv venv -q "$WORK/venv"
    fi
    echo "installing locked deps into $WORK/venv (first run only) ..."
    uv pip install -q --python "$WORK/venv/bin/python" \
        -r "$PACK/cve-submission/requirements.lock.txt"
    PY=$WORK/venv/bin/python
    "$PY" -c 'import fastmcp; v=fastmcp.__version__; assert v.split(".")[0]=="2", f"fastmcp {v} violates >=2.11.3,<3"' \
        || { echo "FastMCP version outside the project constraint" >&2; exit 1; }
fi
echo "python: $PY"

# 5. Record the exact dependency versions next to the evidence.
if command -v uv >/dev/null 2>&1; then
    uv pip freeze --python "$PY" > "$OUT/deps.txt"
else
    "$PY" -m pip freeze > "$OUT/deps.txt"
fi

# 6. Stop only the server this run started, by its own PID.
cleanup() {
    pidfile="$OUT/server.pid"
    [ -f "$pidfile" ] || return 0
    pid=$(cat "$pidfile" 2>/dev/null || true)
    if [ -n "$pid" ] && [ -r "/proc/$pid/cmdline" ] &&
        tr '\0' ' ' < "/proc/$pid/cmdline" | grep -q "server\.py\|ros_mcp\.main"; then
        kill "$pid" 2>/dev/null || true
    fi
}
trap cleanup EXIT

rc=0
"$PY" "$PACK/cve-submission/pocs/e2e_proof.py" | tee "$OUT/run.log" || rc=$?

echo
echo "exit=$rc"
echo "deps: $OUT/deps.txt"
echo "evidence: $OUT"
exit "$rc"
