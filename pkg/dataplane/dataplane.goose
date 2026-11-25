// SPDX-License-Identifier: Apache-2.0

// Protocol-neutral reverse-proxy data plane types, HTTP/1.1 head parser, and core router.
namespace dataplane;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import config from "../config";
import router from "../router";
import state from "../state";

import .types;
import .http1_frontend;
import .proxy_core;
import .conn_fsm;
import .http2_frontend;
import .http3_frontend;
import .worker;
