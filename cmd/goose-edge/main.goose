// SPDX-License-Identifier: Apache-2.0

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import cli from "Lemon4ksan/goose-cli@v0.1.0";
import goose_path from "Lemon4ksan/goose-path@v0.1.0";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import edge from "../..";

extern fn raise_nofile_limit(desired: i64) -> i64 = "edge_raise_nofile_limit";

fn main() {
    let _ = raise_nofile_limit(1048576);
    let code = gateway::run_cli();
    if code != 0 {
        exit(code);
    }
}
