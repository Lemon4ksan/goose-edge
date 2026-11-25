// SPDX-License-Identifier: Apache-2.0

// Workspace umbrella entry for `goose lsp` and whole-repo `goose check`.
import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import config from "./pkg/config";
import router from "./pkg/router";
import state from "./pkg/state";
import control from "./pkg/control";
import dataplane from "./pkg/dataplane";
import acme_mgr from "./pkg/acme_mgr";
