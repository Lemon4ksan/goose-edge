# Changelog

## [0.4.1](https://github.com/Lemon4ksan/goose-edge/compare/v0.4.0...v0.4.1) (2026-12-31)


### Bug Fixes

* **ci:** pass attestations and id-token permissions to release-artifacts ([#30](https://github.com/Lemon4ksan/goose-edge/issues/30)) ([3a3a4b4](https://github.com/Lemon4ksan/goose-edge/commit/3a3a4b4e3ebbe1492d853d17278f4fb0e7b37758))
* **lint:** allow Goose 8 index and bound type aliases ([77b5e26](https://github.com/Lemon4ksan/goose-edge/commit/77b5e267f15a9c2790a7e61e139f1201c0404248))


### Performance Improvements

* **deps,dataplane:** upgrade to goose-wing@v0.9.0 and add opt-in Brotli compression ([46877e2](https://github.com/Lemon4ksan/goose-edge/commit/46877e26dda47bc11efc9544c2e0acc10673b6e2))
* **goose8:** add ensures bounds to index search helpers ([cfd9599](https://github.com/Lemon4ksan/goose-edge/commit/cfd95997de9e214e31626af81b7dde5dc730eb73))
* **goose8:** add internal requires and remove redundant bounds guards ([06deb0c](https://github.com/Lemon4ksan/goose-edge/commit/06deb0c4ae70bf2f6eefc4011c05670fa1d8fcd6))
* **goose8:** mark abortfree local functions ([0554576](https://github.com/Lemon4ksan/goose-edge/commit/0554576a575d0c0e3e0875227f82ac3f59dfaed2))
* **goose8:** mark checkfree local functions ([e842c9f](https://github.com/Lemon4ksan/goose-edge/commit/e842c9fc280e70a5ce36dc48805f0ec11d8d8dea))
* **goose8:** mark enclosing and SPSC helpers abortfree ([1b872c9](https://github.com/Lemon4ksan/goose-edge/commit/1b872c9b1220cf5b3d23ca3deaf6593dc791eda0))
* **goose8:** mark newly abortfree and checkfree helpers ([08a4a8d](https://github.com/Lemon4ksan/goose-edge/commit/08a4a8d4ffce33b4b2dc37853db694325a561571))
* **goose8:** narrow remaining local bounds guards and slice copies ([135228b](https://github.com/Lemon4ksan/goose-edge/commit/135228b62b7a2629eb28e61b1246b22e1952995e))
* **goose8:** refine requires call placement and host normalization capacity guard ([7076793](https://github.com/Lemon4ksan/goose-edge/commit/707679310a3a1dee307e55e7427061f9e9efd0db))
* **goose8:** use optional index types for SPSC partial slab links ([e741b95](https://github.com/Lemon4ksan/goose-edge/commit/e741b9504057f4471b49f3033b18ac406cc34cf7))

## [0.4.0](https://github.com/Lemon4ksan/goose-edge/compare/v0.3.0...v0.4.0) (2026-12-28)


### Features

* **deps,dataplane,config,state:** upgrade to goose-wing@v0.5.0 and fix 0.3.0 bugs ([#9](https://github.com/Lemon4ksan/goose-edge/issues/9)) ([b20588c](https://github.com/Lemon4ksan/goose-edge/commit/b20588c1290e2773be8d08500f125c5341ecaa6b))


### Bug Fixes

* **dataplane,config:** upgrade to goose-wing v0.8.0, close TLS streams on peer EOF, add listener allowed_groups, and trim L4 tunnel memory ([#18](https://github.com/Lemon4ksan/goose-edge/issues/18)) ([240eb38](https://github.com/Lemon4ksan/goose-edge/commit/240eb381e69c8f4840c0eece29d77b74479a1fd9))
* **dataplane,state,config:** fix remaining 0.5.0 gateway bugs ([#11](https://github.com/Lemon4ksan/goose-edge/issues/11)) ([009609e](https://github.com/Lemon4ksan/goose-edge/commit/009609e4272703e953625a8bb3e8b00e25b21b3d))

## [0.3.0](https://github.com/Lemon4ksan/goose-edge/compare/v0.2.0...v0.3.0) (2026-12-17)


### Features

* **dataplane,tls,acme,router:** optimize TLS/memory/IO hot paths and add LB features ([#3](https://github.com/Lemon4ksan/goose-edge/issues/3)) ([825b8e7](https://github.com/Lemon4ksan/goose-edge/commit/825b8e71fe6364d61e2d1132b10cb34c9a263444))
* **deps:** upgrade to goose-wing@v0.4.0 and goose-crypto@v0.9.9 ([a4705bb](https://github.com/Lemon4ksan/goose-edge/commit/a4705bbc98f8f8d5e92de85392287b0187b32893))
* **tls,config,dataplane,bench:** add X25519MLKEM768 hybrid KEX routing and OpenSSL 3.5 benchmark ([#4](https://github.com/Lemon4ksan/goose-edge/issues/4)) ([20c2773](https://github.com/Lemon4ksan/goose-edge/commit/20c2773678064681615892e1c93a205d65e9716e))
* **tls,dataplane,config:** add downstream mTLS, outlier ejection, and retry budgets ([535a459](https://github.com/Lemon4ksan/goose-edge/commit/535a459ddd56cbba748c6f8e775e5ecc45cf75e9))


### Bug Fixes

* **security:** resolve all 7 v0.3.0 code scanning alerts ([#16](https://github.com/Lemon4ksan/goose-edge/issues/16)-[#22](https://github.com/Lemon4ksan/goose-edge/issues/22)) ([e6bb171](https://github.com/Lemon4ksan/goose-edge/commit/e6bb171bb45d85694f15d63e9006d00a6c41f5f6))


### Performance Improvements

* **dataplane:** reduce peak RSS and H2 tail latency under multiplexed load ([8cec678](https://github.com/Lemon4ksan/goose-edge/commit/8cec6780203525c9aa0d0e00b9bbb065e6812f83))

## [0.2.0](https://github.com/Lemon4ksan/goose-edge/compare/v0.1.0...v0.2.0) (2026-12-05)


### Bug Fixes

* **dataplane,control,state,ci:** fix pooled FD double-close, H2 spin, H3 accounting/TLS stall, and CI v2026.5 ([7854d6d](https://github.com/Lemon4ksan/goose-edge/commit/7854d6dbfaded7b9847b958cf0a636715f763248))


### Performance Improvements

* **dataplane,gateway,state:** pool H3 buffers, remove hot copies/dead code, and zero all 25 smells ([dafeb0e](https://github.com/Lemon4ksan/goose-edge/commit/dafeb0e2af9db54e4643dfb60e4f34f0724a73a6))
* **dataplane,router:** eliminate 95.8% of kept BCE checks and speed up H1/proxy/router hot paths ([ea42ecf](https://github.com/Lemon4ksan/goose-edge/commit/ea42ecf3628cb44964e06d13d99a140fce06b23b))


### Documentation

* update Quick start for Goose v2026.5 and goose-wing v0.3.0 ([d074dc3](https://github.com/Lemon4ksan/goose-edge/commit/d074dc3217a4cc96cfdced1e675ed3ccdb1f439e))

## 0.1.0 (2026-11-30)


### Features

* **acme:** add atomic cert storage and automatic RFC 8555 renewal ([1bf79ef](https://github.com/Lemon4ksan/goose-edge/commit/1bf79ef582259311f0a99da3eef3a3ce10a18f1f))
* **config,discovery:** add ACME env overrides and hostname guard on DNS updates ([93724f7](https://github.com/Lemon4ksan/goose-edge/commit/93724f7aeef540e3382b789c944b6c598053d7a5))
* **control:** add Bearer-authenticated Control Plane HTTP API ([ffffdfe](https://github.com/Lemon4ksan/goose-edge/commit/ffffdfe5c6c6ef9274b640324a14de73549dd76d))
* **dataplane,deps,docs:** optimize H1/H2/H3 dataplane, upgrade to goose-wing@v0.2.0, add vendor benchmarks and README ([90e0bfb](https://github.com/Lemon4ksan/goose-edge/commit/90e0bfbb772e5af893acf3e08ab1a6e0fd14fd69))
* **dataplane:** add dual-stack HTTP/3 QUIC frontend with SNI and streaming relay ([142a6a6](https://github.com/Lemon4ksan/goose-edge/commit/142a6a6988c63ad08882d6a4568790ddf126adcf))
* **dataplane:** add HTTP/2 ALPN frontend and multiplexed stream relay ([9f75501](https://github.com/Lemon4ksan/goose-edge/commit/9f75501ec87d74a1ffdc658c46269d1e8dad70c6))
* **dataplane:** add non-blocking multiplexed event-loop worker with TLS SNI, WS, and SSE ([d0f4094](https://github.com/Lemon4ksan/goose-edge/commit/d0f4094aa4f275427ec990a591e9866beb986e0d))
* **dataplane:** add protocol-neutral ProxyCore and Http1Frontend ([a9a3762](https://github.com/Lemon4ksan/goose-edge/commit/a9a3762f861d10227038848d330e14102f15e9f2))
* **discovery:** add periodic DNS A/AAAA target discovery for upstream pools ([4f2e8d9](https://github.com/Lemon4ksan/goose-edge/commit/4f2e8d9a937f415909e96bb9332cad24e27dd486))
* **logging:** add zero-alloc structured NDJSON access logs across H1/H2/H3 ([0cc0c89](https://github.com/Lemon4ksan/goose-edge/commit/0cc0c8940eb035f4e317213ce95a6405f12701d0))
* **router:** add host/path-prefix router, rewrite, and hash-key extractor ([e56055b](https://github.com/Lemon4ksan/goose-edge/commit/e56055b4584a74b47491d202bfc7c871700b121f))
* scaffold goose-edge repository and JSON config schema ([fb0aebd](https://github.com/Lemon4ksan/goose-edge/commit/fb0aebd9e4ff2543502518c4ed86cb1a37649171))
* **state:** add coordinator state, snapshots, metrics, and control mutations ([9b73729](https://github.com/Lemon4ksan/goose-edge/commit/9b7372941086f9f80989903eb6a7b321e27c2fe1))
* **tcp,cluster:** add L4 TCP stream balancing, PROXY v2, dynamic targets, and cluster ACME/node_id support ([6b79caa](https://github.com/Lemon4ksan/goose-edge/commit/6b79caaeaf0b1e4795b4786c14d4dda7c606e80d))
* wire goose-edge gateway entrypoint, IP-hashed acceptors, reload, and E2E suite ([996f277](https://github.com/Lemon4ksan/goose-edge/commit/996f277d88d50aa789608cb21d0b4a295e9e8887))


### Bug Fixes

* **acme:** address review findings on atomic staging, cached fallback, and validation ([5e639ce](https://github.com/Lemon4ksan/goose-edge/commit/5e639ce385be73bcad7dee3ada291bf6dab618c4))
* **acme:** zeroize Sha256Ctx, domain-bind fingerprint cache, and expand negative tests ([0b85acb](https://github.com/Lemon4ksan/goose-edge/commit/0b85acbf5cbc02a835ed62bd6fed8c4957826dfc))
* **ci:** mark scripts executable and use check+AOT for threaded consumer smoke ([d07da29](https://github.com/Lemon4ksan/goose-edge/commit/d07da298a9174b6294925f8cf9f5e794265248a3))
* **config:** address review findings for EdgeConfig root struct, defaults, ACME, and env transactions ([5fd0c63](https://github.com/Lemon4ksan/goose-edge/commit/5fd0c6371136dda8d9d9c870ef99f03c49edf779))
* **control:** reject unknown JSON keys, harden segment/query checks, and add live TLS 1.3 test ([c87c468](https://github.com/Lemon4ksan/goose-edge/commit/c87c468752c51392668b60754bf6feaa40124f73))
* **control:** set socket non-blocking before drain and move &gt;64KiB wire tests to threaded listener ([cad6414](https://github.com/Lemon4ksan/goose-edge/commit/cad641419e9a4a56bccdfaa70264760156bb6ed6))
* **dataplane:** address adversarial review findings for HTTP/2 frontend ([ea5426e](https://github.com/Lemon4ksan/goose-edge/commit/ea5426e43da81d82cea2c4a02802e73275b65a43))
* **dataplane:** address review findings for ProxyCore and Http1Frontend ([016e246](https://github.com/Lemon4ksan/goose-edge/commit/016e24606dbd4e4a57cedce5a321b08bd9cc08b8))
* **dataplane:** eliminate residual H2 spin conditions and fail-open drains ([cf1a16c](https://github.com/Lemon4ksan/goose-edge/commit/cf1a16c007a532c67fa939b2e1539d7579822af2))
* **dataplane:** gate client POLL_READ on pumped stages and drain backpressured relay ([9b66170](https://github.com/Lemon4ksan/goose-edge/commit/9b66170eaab513b26e9c3a6ab9365814d02d961b))
* **dataplane:** harden H2 upstream TLS drain, retry cleanup, and idle checks ([a5e4074](https://github.com/Lemon4ksan/goose-edge/commit/a5e40744daa30948d3af4e8d4d6ce1cbb6ba8b58))
* **dataplane:** preserve H3 retry head slabs, chunked keep-alive, and listener teardown ([7832941](https://github.com/Lemon4ksan/goose-edge/commit/7832941b2616faa7f4cdb5f1cad6281f8e86d4d9))
* **dataplane:** preserve TCP stream connect retries and reselect healthy targets on snapshot swap ([fc1123d](https://github.com/Lemon4ksan/goose-edge/commit/fc1123de3d8439e9086a7ac10789e350bab98776))
* **dataplane:** reserve chunk framing space in H3 req body work and reset retry head offset ([d4a2017](https://github.com/Lemon4ksan/goose-edge/commit/d4a20177a318a698021bdb928459e1dd20c25b9c))
* **dataplane:** resolve HTTP/3 busy-spins, telemetry, retry, and reload issues ([f8d8a3d](https://github.com/Lemon4ksan/goose-edge/commit/f8d8a3dd9b7d3a8bf1a7b1fb35d196b84581d700))
* **dataplane:** resolve Round 1 re-review findings on snapshot guards, no-spin TLS, and lint ([9edcca7](https://github.com/Lemon4ksan/goose-edge/commit/9edcca7b6e9591eb89e066f96c49acb4a6516bd1))
* **dataplane:** resolve Task 6 review findings on TLS, poller wakeups, telemetry, and reload ([79a8d1d](https://github.com/Lemon4ksan/goose-edge/commit/79a8d1da32d533e3423f703ca44320409c153ba7))
* **gateway:** harden control thread zeroization, atomic broadcast, and drain check ([f6bd95c](https://github.com/Lemon4ksan/goose-edge/commit/f6bd95c6417d1eaa1026f0a121237557e6e51091))
* **gateway:** preserve config_version monotonicity, retry failed broadcasts, and guard snapshot reconcile ([b1986dc](https://github.com/Lemon4ksan/goose-edge/commit/b1986dc243ed0e329c37475fed87f90dd315ecf9))
* **logging:** resolve access log review findings and test invariants ([875ab03](https://github.com/Lemon4ksan/goose-edge/commit/875ab0389bf678b6713a12e121b87c7bd29f490d))
* resolve whole-branch review findings, retry health sync, and static gates ([98aaece](https://github.com/Lemon4ksan/goose-edge/commit/98aaeceb78efa0b1c7fbd530be1e4e4d76f32221))
* **state:** address review findings on cert loading, SNI atomicity, and SPSC hygiene ([f576904](https://github.com/Lemon4ksan/goose-edge/commit/f5769046fe32b58697924365d73937960c092753))
* **state:** assemble split SPSC frames non-blockingly per consumer ([c6fba72](https://github.com/Lemon4ksan/goose-edge/commit/c6fba722f6e3b23eeef682dde6e28e0906a256af))
* **state:** pool SPSC partial slabs and add spsc_discard_framed_rx teardown ([1771da2](https://github.com/Lemon4ksan/goose-edge/commit/1771da26937ff7d14143e088a5c7cea41b86158a))
* **tests:** add portable edge_setenv shim to restore 13/13 LIT tests ([1e49500](https://github.com/Lemon4ksan/goose-edge/commit/1e495006938eda8013cfad8d06172f3fcc89d74f))


### Performance Improvements

* **dataplane:** single-pass H1 Connection scanner and zero-ReverseProxy ProxyCore ([dcdf513](https://github.com/Lemon4ksan/goose-edge/commit/dcdf513036a2d6580020190db5c28bec804f817f))
* **edge:** eliminate compiler smells, BCE checks, and hot-path copies ([ed2804f](https://github.com/Lemon4ksan/goose-edge/commit/ed2804fefe2a57b4f99eb622ce4abb23670243a0))
* **edge:** reuse snapshot slots, fuse JSON/Prometheus formatting, and tighten hot-path scopes ([3b04bba](https://github.com/Lemon4ksan/goose-edge/commit/3b04bba283bd7c4988ddfadad8ef192196caac86))
* **stacks:** compress worker and main data stacks ([f25e806](https://github.com/Lemon4ksan/goose-edge/commit/f25e806b17b013a0ed09cfc5737c0cd0e54ff748))
* **state:** pass target stats by reference and inline Prometheus label fast path ([9d76e38](https://github.com/Lemon4ksan/goose-edge/commit/9d76e38d199ce14dbb74c12bb13d5f94e6f5e159))
