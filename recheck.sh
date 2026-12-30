#!/bin/bash
# Periodic check: refresh the SDK and sources, run every suite, write results/<time>.md.
# Exit code: 0 no new finding, 1 new findings, 2 environment problem.
cd "$(dirname "$0")" || exit 2
./setup.sh || exit 2
exec python3 cjfuzz.py run --suite "${SUITES:-fault,cli,unit,rand}" --time "${SECONDS_TOTAL:-900}" "$@"
