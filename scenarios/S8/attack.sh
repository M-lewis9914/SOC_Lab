#!/usr/bin/env bash
cat <<'PS'
Invoke-AtomicTest T1003.001 -ShowDetailsBrief
Invoke-AtomicTest T1003.001 -TestNumbers <n>
Invoke-AtomicTest T1003.001 -TestNumbers <n> -Cleanup
PS
