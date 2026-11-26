#!/usr/bin/env bash
# Copyright (C) 2026 NightBid Contributors
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

COMPACTC_BIN="${COMPACTC_BIN:-compactc}"

if ! command -v "$COMPACTC_BIN" >/dev/null 2>&1; then
  echo "compactc not found in PATH; install compact-v0.36.1 or set COMPACTC_BIN." >&2
  exit 1
fi

"$COMPACTC_BIN" --version
mkdir -p managed/nightbid
"$COMPACTC_BIN" --skip-zk contracts/nightbid.compact managed/nightbid
echo "Compiled contracts/nightbid.compact into managed/nightbid/"
