#!/usr/bin/env bash
# Runs the migration + RLS tests on a throwaway database.
# Usage: PGHOST=... PGPORT=... PGUSER=postgres supabase/tests/run.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
DB=lockedin_test_$$
createdb "$DB"
trap 'dropdb --if-exists "$DB"' EXIT
psql -X -q -v ON_ERROR_STOP=1 -d "$DB" -f supabase/tests/supabase_stub.sql
psql -X -q -v ON_ERROR_STOP=1 -d "$DB" -f supabase/migrations/20261226000000_init.sql
psql -X -q -v ON_ERROR_STOP=1 -d "$DB" -f supabase/tests/rls_test.sql
