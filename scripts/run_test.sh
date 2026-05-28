#!/bin/bash
#
# DEPRECATED — this script targets the ../av-test-agent sibling repo which has
# been retired in favour of the Python/TS SDKs (~/python/kernel-sdk and ~/js).
# Kept for reference only; rewrite as a thin shell over the SDK test suites
# once those exist (see tasks/todo.md Phase 7 "SDK round-trip tests").
#
# For the canonical post-rename smoke test today, use:
#   scripts/enc_setup.go  +  scripts/enc_test.py
#
set -e

# 0. Environment Setup
export DATABASE_URL="postgres://postgres:postgres@127.0.0.1:5432/onkernel_db?sslmode=disable"
export TARGET_STRIPE_URL="http://localhost:9090/api/stripe"
export TARGET_SWAN_URL="http://localhost:9090/api/swan"
export TARGET_POSTGRES_URL="http://localhost:9090/api/postgres"

# 0.5 Clean up metrics for fresh run
echo "--- Wiping audit and approval metrics ---"
psql "${DATABASE_URL}" -c "DELETE FROM audit_events; DELETE FROM pending_approvals;"

# 1. Start Servers in background
echo "--- Ensuring port 8080 is free ---"
lsof -ti:8080 | xargs kill -9 2>/dev/null || true
sleep 1

echo "--- Starting Proxy Server ---"
go run cmd/proxy/main.go -config config/vault.yaml &
PROXY_PID=$!

echo "--- Starting Mock Target Server ---"
go run scripts/mock_target.go &
MOCK_PID=$!

# Wait for proxy to be ready
sleep 5

# Function to cleanup background processes
cleanup() {
    echo "--- Cleaning up processes ---"
    kill $PROXY_PID $MOCK_PID 2>/dev/null || true
}
trap cleanup EXIT

# 2. Seed Governance Configurations
echo "--- Seeding Governance Configurations ---"
go run scripts/seed_db.go

# 3. Run Selected Test Suite
TEST_TYPE=${1:-test1}

if [ "$TEST_TYPE" == "test1" ]; then
    echo "--- Running E2E Test Suite (SelfersAI Refund Protected) ---"
    uv run ../av-test-agent/selfers_refund_protected.py
elif [ "$TEST_TYPE" == "test2" ]; then
    echo "--- Running E2E Test Suite (DataPro Data Access Protected) ---"
    uv run ../av-test-agent/datapro_data_access_protected.py
else
    echo "Unknown test type: $TEST_TYPE"
    exit 1
fi
