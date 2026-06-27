#!/usr/bin/env bash
# Run the /cli E2E crypto test suite (Python self-test, Node<->Python interop,
# live broker integration). Exits non-zero if any suite fails.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
echo "=== php -l (cli PHP) ==="
for f in io.php index.php cli_auth.php; do php -l "$HERE/../../cli/$f"; done
echo; echo "=== python self-test ==="; python3 "$HERE/test_e2e_self.py"
echo; echo "=== node<->python interop ==="; node "$HERE/test_e2e_interop.mjs"
echo; echo "=== live broker integration ==="; python3 "$HERE/test_e2e_live.py"
echo; echo "ALL CLI E2E SUITES PASSED"
