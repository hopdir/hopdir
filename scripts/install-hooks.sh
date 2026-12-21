#!/usr/bin/env bash
# Points git at the repository's hooks in .githooks/ (pre-commit runs scripts/check.sh).
set -euo pipefail
cd "$(dirname "$0")/.."
git config core.hooksPath .githooks
chmod +x .githooks/* scripts/check.sh
echo "Git hooks installed (core.hooksPath = .githooks)."
