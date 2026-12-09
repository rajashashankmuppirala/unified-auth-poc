#!/usr/bin/env bash
# Runs inside a test runner container: Maven failsafe for the tagged suite of this runner role.
set -euo pipefail
cd /workspace
role=${RUNNER_ROLE:?RUNNER_ROLE not set}
groups=${TEST_GROUPS:-"probe | $role"}
exec mvn -B -Pe2e -pl integration-tests verify -Dgroups="$groups" -Dsurefire.failIfNoSpecifiedTests=false -DskipTests=false "$@"
