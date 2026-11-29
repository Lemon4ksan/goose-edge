// SPDX-License-Identifier: Apache-2.0

// Public CLI flag parser for `goose-edge`.
namespace gateway;

import .types;
import .cli_internal;

// Parses CLI flags (`--help`, `--check-config`, `--config <path>`) from `argv`.
// Clears `out` on entry and on parse failure.
//
// Example:
//   argv = ["goose-edge", "--config", "edge.json", "--check-config"]
//   returns: true, out = { check_config: true, config_path: "edge.json", .. }
fn parse_cli_flags(argv: const u8[:][:], out: CliArgs&) -> bool {
    out = CliArgs { .. };
    var skip_next = false;
    for i in argv.len {
        if i == 0 { continue; }
        if skip_next {
            skip_next = false;
            continue;
        }
        guard gateway_internal::step_cli_arg(argv, i, skip_next, out) else {
            out = CliArgs { .. };
            return false;
        }
    }
    return true;
}
