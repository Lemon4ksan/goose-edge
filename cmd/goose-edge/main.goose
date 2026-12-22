// SPDX-License-Identifier: Apache-2.0

import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.5.0";
import edge from "../..";

extern fn raise_nofile_limit(desired: i64) -> i64 = "edge_raise_nofile_limit";

fn main() {
    let _ = raise_nofile_limit(1048576);
    let code = gateway::run_cli();
    if code != 0 {
        exit(code);
    }
}
