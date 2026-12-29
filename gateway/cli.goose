// SPDX-License-Identifier: Apache-2.0

// Public CLI flag parser for `goose-edge`.
namespace gateway;

import cli from "Lemon4ksan/goose-cli@v0.1.0";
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
    var sc = cli::new_scanner(1);
    loop {
        let tok = cli::next(sc, argv);
        if tok.kind == cli::TokenKind.End { break; }
        guard gateway_internal::apply_cli_token(sc, argv, tok, out) else {
            out = CliArgs { .. };
            return false;
        }
    }
    return true;
}
