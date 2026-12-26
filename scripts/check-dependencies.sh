#!/usr/bin/env bash
# The Sei repository depends on this one, so nothing here may depend on it.
set -euo pipefail
cargo metadata --locked --format-version 1 | python3 -c '
import json, sys
metadata = json.load(sys.stdin)
outside = [p["name"] for p in metadata["packages"]
    if p["name"].split("-")[0] == "sei" and p["id"] not in metadata["workspace_members"]]
if outside:
    sys.exit(f"these belong to the Sei repository: {outside}")
'
