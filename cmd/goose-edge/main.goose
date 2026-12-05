// SPDX-License-Identifier: Apache-2.0

import std;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing from "github.com/Lemon4ksan/goose-wing@v0.3.0";
import edge from "../..";

fn main() {
    let code = gateway::run_cli();
    if code != 0 {
        exit(code);
    }
}
