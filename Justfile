# Task runner for goose-edge (`just` prints grouped commands)

set windows-shell := ["powershell.exe", "-NoLogo", "-ExecutionPolicy", "Bypass", "-Command"]

ext := if os_family() == "windows" { ".exe" } else { "" }

[private]
default:
    @just --list --unsorted

# Format all Goose source files in place
fmt:
    goose format .

# Verify Goose source formatting without modifying files
fmt-check:
    goose format --check .

# Typecheck workspace and entrypoint packages offline
check:
    goose check --offline workspace.goose
    goose check --offline edge.goose
    goose check --offline cmd/goose-edge/main.goose

# Run offline Goose LIT test suites
[unix]
test:
    mkdir -p build
    cc="${GOOSE_CC:-}"; if [ -z "$cc" ]; then if [ "${GOOSE_NO_CLUTCH:-0}" != "1" ] && command -v clutch >/dev/null 2>&1; then cc=clutch; else cc=gcc; fi; fi
    goose build --offline -O0 --cc "$cc" tests/lit/verify_config.goose -o build/verify_config{{ ext }}
    ./build/verify_config{{ ext }}
    goose build --offline -O0 --cc "$cc" tests/lit/verify_router.goose -o build/verify_router{{ ext }}
    ./build/verify_router{{ ext }}
    goose build --offline -O0 --cc "$cc" tests/lit/verify_state_coordinator.goose -o build/verify_state_coordinator{{ ext }}
    ./build/verify_state_coordinator{{ ext }}
    goose build --offline -O0 --cc "$cc" tests/lit/verify_control_api.goose -o build/verify_control_api{{ ext }}
    ./build/verify_control_api{{ ext }}
    goose build --offline -O0 --cc "$cc" tests/lit/verify_proxy_core.goose -o build/verify_proxy_core{{ ext }}
    ./build/verify_proxy_core{{ ext }}
    goose build --offline -O0 --cc "$cc" tests/lit/verify_control_tls_live.goose -o build/verify_control_tls_live{{ ext }}
    ./build/verify_control_tls_live{{ ext }}
    goose build --offline -O0 --cc "$cc" tests/lit/verify_dataplane_live.goose -o build/verify_dataplane_live{{ ext }}
    ./build/verify_dataplane_live{{ ext }}
    goose build --offline -O0 --cc "$cc" tests/lit/verify_dataplane_h2_live.goose -o build/verify_dataplane_h2_live{{ ext }}
    ./build/verify_dataplane_h2_live{{ ext }}
    goose build --offline -O0 --cc "$cc" tests/lit/verify_dataplane_h3_live.goose -o build/verify_dataplane_h3_live{{ ext }}
    ./build/verify_dataplane_h3_live{{ ext }}
    goose build --offline -O0 --cc "$cc" tests/lit/verify_acme_mgr.goose -o build/verify_acme_mgr{{ ext }}
    ./build/verify_acme_mgr{{ ext }}
    goose build --offline -O0 --cc "$cc" tests/lit/verify_cluster_acme_and_node_id.goose -o build/verify_cluster_acme_and_node_id{{ ext }}
    ./build/verify_cluster_acme_and_node_id{{ ext }}
    goose build --offline -O0 --cc "$cc" tests/lit/verify_goose_edge_e2e.goose -o build/verify_goose_edge_e2e{{ ext }}
    ./build/verify_goose_edge_e2e{{ ext }}
    goose build --offline -O0 --cc "$cc" tests/lit/verify_tcp_stream_live.goose -o build/verify_tcp_stream_live{{ ext }}
    ./build/verify_tcp_stream_live{{ ext }}
    goose build --offline -O0 --cc "$cc" tests/lit/verify_speedup_features.goose -o build/verify_speedup_features{{ ext }}
    ./build/verify_speedup_features{{ ext }}
    goose build --offline -O0 --cc "$cc" tests/lit/verify_mtls_outlier_retry.goose -o build/verify_mtls_outlier_retry{{ ext }}
    ./build/verify_mtls_outlier_retry{{ ext }}
    goose build --offline -O0 --cc "$cc" tests/lit/verify_architecture_contracts.goose -o build/verify_architecture_contracts{{ ext }}
    ./build/verify_architecture_contracts{{ ext }}

[windows]
test:
    New-Item -ItemType Directory -Force -Path build | Out-Null
    $cc = if ($env:GOOSE_CC) { $env:GOOSE_CC } elseif ($env:GOOSE_NO_CLUTCH -ne '1' -and ($clutchCmd = Get-Command clutch -ErrorAction SilentlyContinue)) { $clutchCmd.Source } elseif (Test-Path ../goose-wing/tools/cc_windows.cmd) { (Resolve-Path ../goose-wing/tools/cc_windows.cmd).Path } else { 'gcc' }; goose build --offline -O0 --cc $cc tests/lit/verify_config.goose -o build/verify_config.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; .\build\verify_config.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; goose build --offline -O0 --cc $cc tests/lit/verify_router.goose -o build/verify_router.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; .\build\verify_router.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; goose build --offline -O0 --cc $cc tests/lit/verify_state_coordinator.goose -o build/verify_state_coordinator.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; .\build\verify_state_coordinator.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; goose build --offline -O0 --cc $cc tests/lit/verify_control_api.goose -o build/verify_control_api.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; .\build\verify_control_api.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; goose build --offline -O0 --cc $cc tests/lit/verify_proxy_core.goose -o build/verify_proxy_core.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; .\build\verify_proxy_core.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; goose build --offline -O0 --cc $cc tests/lit/verify_control_tls_live.goose -o build/verify_control_tls_live.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; .\build\verify_control_tls_live.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; goose build --offline -O0 --cc $cc tests/lit/verify_dataplane_live.goose -o build/verify_dataplane_live.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; .\build\verify_dataplane_live.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; goose build --offline -O0 --cc $cc tests/lit/verify_dataplane_h2_live.goose -o build/verify_dataplane_h2_live.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; .\build\verify_dataplane_h2_live.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; goose build --offline -O0 --cc $cc tests/lit/verify_dataplane_h3_live.goose -o build/verify_dataplane_h3_live.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; .\build\verify_dataplane_h3_live.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; goose build --offline -O0 --cc $cc tests/lit/verify_acme_mgr.goose -o build/verify_acme_mgr.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; .\build\verify_acme_mgr.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; goose build --offline -O0 --cc $cc tests/lit/verify_cluster_acme_and_node_id.goose -o build/verify_cluster_acme_and_node_id.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; .\build\verify_cluster_acme_and_node_id.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; goose build --offline -O0 --cc $cc tests/lit/verify_goose_edge_e2e.goose -o build/verify_goose_edge_e2e.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; .\build\verify_goose_edge_e2e.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; goose build --offline -O0 --cc $cc tests/lit/verify_tcp_stream_live.goose -o build/verify_tcp_stream_live.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; .\build\verify_tcp_stream_live.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; goose build --offline -O0 --cc $cc tests/lit/verify_speedup_features.goose -o build/verify_speedup_features.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; .\build\verify_speedup_features.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; goose build --offline -O0 --cc $cc tests/lit/verify_mtls_outlier_retry.goose -o build/verify_mtls_outlier_retry.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; .\build\verify_mtls_outlier_retry.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; goose build --offline -O0 --cc $cc tests/lit/verify_architecture_contracts.goose -o build/verify_architecture_contracts.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; .\build\verify_architecture_contracts.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# Build the goose-edge gateway binary into build/
[unix]
build:
    mkdir -p build
    cc="${GOOSE_CC:-}"; if [ -z "$cc" ]; then if [ "${GOOSE_NO_CLUTCH:-0}" != "1" ] && command -v clutch >/dev/null 2>&1; then cc=clutch; else cc=gcc; fi; fi
    goose build --offline -O2 --cc "$cc" cmd/goose-edge/main.goose -o build/goose-edge{{ ext }}

[windows]
build:
    New-Item -ItemType Directory -Force -Path build | Out-Null
    $cc = if ($env:GOOSE_CC) { $env:GOOSE_CC } elseif ($env:GOOSE_NO_CLUTCH -ne '1' -and ($clutchCmd = Get-Command clutch -ErrorAction SilentlyContinue)) { $clutchCmd.Source } elseif (Test-Path ../goose-wing/tools/cc_windows.cmd) { (Resolve-Path ../goose-wing/tools/cc_windows.cmd).Path } else { 'gcc' }; goose build --offline -O2 --cc $cc cmd/goose-edge/main.goose -o build/goose-edge{{ ext }}

# Run static cycles-vs-SLOC scan with Goose compiler smells breakdown
sloc target=".":
    goose-lit sloc "{{ target }}" --smells

# Enforce G-CRAP regression ratchet against .lit/baseline
ratchet:
    goose-lit crap . --baseline .lit/baseline --delta 5.0

# Run static G-CRAP complexity radar
crap target="." threshold="25.0":
    goose-lit crap "{{ target }}" --threshold {{ threshold }}

# Enforce unified G-CRAP gate on a file
gate target max_gcrap="25":
    goose-lit gate "{{ target }}" {{ max_gcrap }}

# Enforce strict code clarity and anti-bloat invariants
lint-invariants target="":
    python scripts/lint_invariants.py {{ if target == "" { "--staged" } else { "--target-file " + target } }} --strict-examples

# Enforce package dependency direction and namespace rules
arch-check:
    python scripts/lint_architecture.py

# Configure git to use repository pre-commit hooks
install-hooks:
    git config core.hooksPath .githooks

# Format C shims with clang-format
c-fmt:
    clang-format --style=file:shim/.clang-format -i shim/*.c

# Verify C shim formatting with clang-format
c-fmt-check:
    clang-format --style=file:shim/.clang-format --dry-run --Werror shim/*.c

# Enforce SLOC, anti-packing, and compiler-smell ratchet against .lit/sloc-baseline
sloc-ratchet:
    goose-lit sloc . --baseline .lit/sloc-baseline --check-packing --check-smells --sloc-delta 0

# Run live RDTSC cycle correlation against .lit/sloc-map and .lit/sloc-baseline
[unix]
sloc-profile target="." benchtime="15":
    cc="${GOOSE_CC:-}"; if [ -z "$cc" ]; then if [ "${GOOSE_NO_CLUTCH:-0}" != "1" ] && command -v clutch >/dev/null 2>&1; then cc=clutch; else cc=gcc; fi; fi
    goose-lit sloc "{{ target }}" --map .lit/sloc-map --run-profile --cc "$cc" --benchtime {{ benchtime }} --baseline .lit/sloc-baseline --check-packing

[windows]
sloc-profile target="." benchtime="15":
    $cc = if ($env:GOOSE_CC) { $env:GOOSE_CC } elseif ($env:GOOSE_NO_CLUTCH -ne '1' -and ($clutchCmd = Get-Command clutch -ErrorAction SilentlyContinue)) { $clutchCmd.Source } elseif (Test-Path ../goose-wing/tools/cc_windows.cmd) { (Resolve-Path ../goose-wing/tools/cc_windows.cmd).Path } else { 'gcc' }; goose-lit sloc "{{ target }}" --map .lit/sloc-map --run-profile --cc $cc --benchtime {{ benchtime }} --baseline .lit/sloc-baseline --check-packing

# Save static SLOC baseline (preserves existing RDTSC scope cycles)
sloc-save:
    goose-lit sloc . --check-packing --save-baseline .lit/sloc-baseline

# Capture live RDTSC cycles and save full .lit/sloc-baseline
[unix]
sloc-save-profile benchtime="15":
    cc="${GOOSE_CC:-}"; if [ -z "$cc" ]; then if [ "${GOOSE_NO_CLUTCH:-0}" != "1" ] && command -v clutch >/dev/null 2>&1; then cc=clutch; else cc=gcc; fi; fi
    goose-lit sloc . --map .lit/sloc-map --run-profile --cc "$cc" --benchtime {{ benchtime }} --check-packing --save-baseline .lit/sloc-baseline

[windows]
sloc-save-profile benchtime="15":
    $cc = if ($env:GOOSE_CC) { $env:GOOSE_CC } elseif ($env:GOOSE_NO_CLUTCH -ne '1' -and ($clutchCmd = Get-Command clutch -ErrorAction SilentlyContinue)) { $clutchCmd.Source } elseif (Test-Path ../goose-wing/tools/cc_windows.cmd) { (Resolve-Path ../goose-wing/tools/cc_windows.cmd).Path } else { 'gcc' }; goose-lit sloc . --map .lit/sloc-map --run-profile --cc $cc --benchtime {{ benchtime }} --check-packing --save-baseline .lit/sloc-baseline
