#!/bin/bash
# Periodic check: refresh the SDK and sources, run the fuzz suites (cjo,unit,rand), write results/<time>.md.
# REGRESSION=1 also runs the robustness suites (fault,cli,root).
# Exit code: 0 no new finding, 1 new findings, 2 environment problem.
cd "$(dirname "$0")" || exit 2
./setup.sh || exit 2
SUITES="${SUITES:-cjo,unit,rand}"
if [ -n "$REGRESSION" ]; then SUITES="$SUITES,fault,cli,root"; fi
exec python3 cjfuzz.py run --suite "$SUITES" --time "${SECONDS_TOTAL:-900}" "$@"
