#!/bin/sh
set -eu
cd "$(dirname "$0")"
python="${1:-../ndn-agent-lab/.venv/bin/python}"
case "$(uname -s)" in
    Darwin) ext=dylib ;;
    Linux) ext=so ;;
    *) echo "This build helper supports macOS and Linux" >&2; exit 1 ;;
esac
export CARGO_TARGET_DIR="$PWD/target"
cargo build --locked -p ndn-core-node -p svs-v3-lab
cp "target/debug/libndn_core_node.$ext" bindings/node/ndn.node
uv pip install --python "$python" --reinstall ./bindings/python
