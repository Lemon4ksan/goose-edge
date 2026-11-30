// SPDX-License-Identifier: Apache-2.0

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.2.0";
import edge from "../..";

fn main() {
    let code = gateway::run_cli();
    if code != 0 {
        exit(code);
    }
}
