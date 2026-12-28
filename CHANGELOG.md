# Changelog

## [1.11.0](https://github.com/tamga-sh/tamga-java/compare/v1.10.0...v1.11.0) (2026-12-28)


### Features

* add release listing and reads and the package upgrade check for container images ([#93](https://github.com/tamga-sh/tamga-java/issues/93)) ([7a49bc9](https://github.com/tamga-sh/tamga-java/commit/7a49bc92d6a1865e20021ad83418b929e5d7021d))
* add verified downloads, installation identity and heartbeat sequence ([#91](https://github.com/tamga-sh/tamga-java/issues/91)) ([815f0af](https://github.com/tamga-sh/tamga-java/commit/815f0af5d141b8d2ec9b3901fc1e64ce8eb5959c))

## [1.10.0](https://github.com/tamga-sh/tamga-java/compare/v1.9.1...v1.10.0) (2026-12-15)


### Features

* add offline activation ([8b438d8](https://github.com/tamga-sh/tamga-java/commit/8b438d8dcdba9658cda0a800206e66731d3e9f6d))


### Bug Fixes

* offline activation G-INT follow-ups (A39-A45, A47) ([#88](https://github.com/tamga-sh/tamga-java/issues/88)) ([c3762a0](https://github.com/tamga-sh/tamga-java/commit/c3762a08d66e32120bb5d190cf83dca02edb97df))

## [1.9.1](https://github.com/tamga-sh/tamga-java/compare/v1.9.0...v1.9.1) (2026-12-11)


### Features

* **testing:** add a test-only ML-DSA-87 signer and signed-artefact builders ([#84](https://github.com/tamga-sh/tamga-java/issues/84)) ([055e299](https://github.com/tamga-sh/tamga-java/commit/055e2999dd89495d30306b45640da7139a2c9ba4))

## [1.9.0](https://github.com/tamga-sh/tamga-java/compare/v1.8.0...v1.9.0) (2026-12-10)


### Features

* verify signatures with ML-DSA-87 under per-format FIPS 204 contexts ([723b9c5](https://github.com/tamga-sh/tamga-java/commit/723b9c55eee9cda3ce4ec2633acd67ad7c827e08))

## [1.8.0](https://github.com/tamga-sh/tamga-java/compare/v1.7.0...v1.8.0) (2026-12-05)


### Features

* **model:** read the server's fingerprint provenance and rating ([#80](https://github.com/tamga-sh/tamga-java/issues/80)) ([0e6d3ea](https://github.com/tamga-sh/tamga-java/commit/0e6d3ea9ef11aefaa694fba397c8cc4baa1f29b4))

## [1.7.0](https://github.com/tamga-sh/tamga-java/compare/v1.6.1...v1.7.0) (2026-12-02)


### Features

* **fingerprint:** hardware fingerprint detection (tamga-hw-v1) ([#78](https://github.com/tamga-sh/tamga-java/issues/78)) ([d857eec](https://github.com/tamga-sh/tamga-java/commit/d857eec6f3dc823c0dd2579d740f01a53712fbf3))

## [1.6.1](https://github.com/tamga-sh/tamga-java/compare/v1.6.0...v1.6.1) (2026-12-01)


### Bug Fixes

* **transport:** request the identity encoding so a signed response is hashed exactly as received ([#72](https://github.com/tamga-sh/tamga-java/issues/72)) ([6e29819](https://github.com/tamga-sh/tamga-java/commit/6e29819e19e885cc26c855521a3ebc1fff4c6468))

## [1.6.0](https://github.com/tamga-sh/tamga-java/compare/v1.5.1...v1.6.0) (2026-12-01)


### Features

* **checkout:** require license_id and policy_id on every verified machine file ([#66](https://github.com/tamga-sh/tamga-java/issues/66)) ([c067ace](https://github.com/tamga-sh/tamga-java/commit/c067acef2543f19277f54c82ded4e752089b9103))

## [1.5.1](https://github.com/tamga-sh/tamga-java/compare/v1.5.0...v1.5.1) (2026-11-30)


### Bug Fixes

* repair the CheckOutOptions javadoc reference and run javadoc in check ([#64](https://github.com/tamga-sh/tamga-java/issues/64)) ([e73e675](https://github.com/tamga-sh/tamga-java/commit/e73e67525dc6b05119c4227f7ec71bc51be4baab))

## [1.5.0](https://github.com/tamga-sh/tamga-java/compare/v1.4.5...v1.5.0) (2026-11-30)


### Features

* **security:** bind offline files to product, policy and machine; verify response signatures; add offline proof v2 ([#63](https://github.com/tamga-sh/tamga-java/issues/63)) ([b0c55c1](https://github.com/tamga-sh/tamga-java/commit/b0c55c19a2a4cc2c93abf6a93c0817c933b98514))


### Bug Fixes

* **deps:** patch jackson 2.22.4 (GHSA-cxp5-3px4-pw24, GHSA-wv8q-qhhj-9h54, GHSA-7hhh-6rmp-j9qf, GHSA-p6pp-m3f8-5c89) and refresh dependencies ([#61](https://github.com/tamga-sh/tamga-java/issues/61)) ([d1644a7](https://github.com/tamga-sh/tamga-java/commit/d1644a7cb4efe2b842b2b377bd8da8307a4581ba))

## [1.4.5](https://github.com/tamga-sh/tamga-java/compare/v1.4.4...v1.4.5) (2026-09-12)


### Bug Fixes

* replace retired uses/max_uses counter with per-entitlement meters ([#55](https://github.com/tamga-sh/tamga-java/issues/55)) ([dd08fa9](https://github.com/tamga-sh/tamga-java/commit/dd08fa92f765988e782b291dca951820b16ff614))

## [1.4.4](https://github.com/tamga-sh/tamga-java/compare/v1.4.3...v1.4.4) (2026-09-05)


### Bug Fixes

* carry the error meta, type the key-material 422s, and adopt the machine a 409 names ([9823a3a](https://github.com/tamga-sh/tamga-java/commit/9823a3a63118f18534ed3916593c6a0fdee3a436))
* **checkout:** reject a fast-path machine whose fingerprint doesn't match ([795aac6](https://github.com/tamga-sh/tamga-java/commit/795aac647e7339e5ba45cf48c84068284ce08d73))
* error meta, key-material 422s, meta.machineId fast path (1.4.4) ([93cba19](https://github.com/tamga-sh/tamga-java/commit/93cba1957e771b5ddbe979f5e1bf0eab49d459c5))

## [1.4.3](https://github.com/tamga-sh/tamga-java/compare/v1.4.2...v1.4.3) (2026-09-04)


### Miscellaneous Chores

* **deps:** release the dependency updates as 1.4.3 ([#50](https://github.com/tamga-sh/tamga-java/issues/50)) ([cf0cb84](https://github.com/tamga-sh/tamga-java/commit/cf0cb8433f4e018bec92aad6067107c39aba48f8))

## [1.4.2](https://github.com/tamga-sh/tamga-java/compare/v1.4.1...v1.4.2) (2026-08-21)


### Bug Fixes

* canonicalise a fingerprint before it becomes a second seat ([44628f2](https://github.com/tamga-sh/tamga-java/commit/44628f2fd18de987dc44383cde9abf570533eb66))
* match a signing key on its served id alone ([3f70de7](https://github.com/tamga-sh/tamga-java/commit/3f70de790c2953ab25eb5aa7f101dd66f1791762))
* measure the JDK client too, since the caller's fetch is theirs ([116956c](https://github.com/tamga-sh/tamga-java/commit/116956c4d3a5104518be6bc6f6a98855d4830cab))
* point a test at the path its name claims to cover (M22) ([b2b4b8c](https://github.com/tamga-sh/tamga-java/commit/b2b4b8c67e610830ce3f357871782ef332e7e7c2))
* reach a release's artifacts now that a licence key may (M25) ([a27ce79](https://github.com/tamga-sh/tamga-java/commit/a27ce79bf4b27336f421afaa42ccc2a394b0f92c))
* refuse a download URL this SDK would not fetch itself ([038b43e](https://github.com/tamga-sh/tamga-java/commit/038b43eb7b67fd4c7eb602aae588c3afb51bdda0))
* say what the download redirect really leaks, and to which host ([b78f8a2](https://github.com/tamga-sh/tamga-java/commit/b78f8a2e79f056c0d870f2e302fd1049adc4248b))
* verify offline files across a key rotation, reach a release's artifacts, and canonicalise fingerprints ([9132ef3](https://github.com/tamga-sh/tamga-java/commit/9132ef326c4573a5492ae8abe91decedd06486d0))
* verify offline files against the key set their kid names (M22) ([154040e](https://github.com/tamga-sh/tamga-java/commit/154040ed13270cccf715a2458e71c55e31b37828))

## [1.4.1](https://github.com/tamga-sh/tamga-java/compare/v1.4.0...v1.4.1) (2026-08-21)


### Bug Fixes

* keep the dependency snippets' version current at release ([8ab7624](https://github.com/tamga-sh/tamga-java/commit/8ab7624eff5c0cf6060da58d88ff032f0601113a))
* keep the dependency snippets' version current at release ([f109724](https://github.com/tamga-sh/tamga-java/commit/f109724311b8dd90ddef5ea845467844ec858c10))

## [1.4.0](https://github.com/tamga-sh/tamga-java/compare/v1.3.1...v1.4.0) (2026-08-21)


### Features

* model the four x-ratelimit headers the server really sets ([3026bdd](https://github.com/tamga-sh/tamga-java/commit/3026bddf6b9592a61b5992c6d0ea14f052846cf6))
* pin the rate-limit surface, absence included ([eaa2662](https://github.com/tamga-sh/tamga-java/commit/eaa2662706edcf27f4fc20db6b49cf7d5e5bc250))
* record what the rate-limit headers say and where they surface ([eac10ee](https://github.com/tamga-sh/tamga-java/commit/eac10eeaa4cf4206de85a4274637149bc9095e2c))
* surface the x-ratelimit headers on response metadata (M19) ([4912954](https://github.com/tamga-sh/tamga-java/commit/49129540ec9c463a9ec990e0b2351b32abf8a0ca))

## [1.3.1](https://github.com/tamga-sh/tamga-java/compare/v1.3.0...v1.3.1) (2026-08-21)


### Bug Fixes

* add the endpoint surface the SDK could not reach ([d22004e](https://github.com/tamga-sh/tamga-java/commit/d22004ead7078b56f315a3462882bc7ae3731612))
* add the endpoint surface the SDK could not reach ([3ad3c94](https://github.com/tamga-sh/tamga-java/commit/3ad3c94f7374cc2d8e6db714c44d18792f113d56))
* align the client with the current tamga-api server contract ([c2926e2](https://github.com/tamga-sh/tamga-java/commit/c2926e28cbf81512aef7d66ee384f6540452a80e))
* align the SDK with the current tamga-api server contract ([6b9cf39](https://github.com/tamga-sh/tamga-java/commit/6b9cf3984560f8aade6a7e63e5c23893b82d0609))
* close the security review's LOWs and the codecov patch gap ([99d3175](https://github.com/tamga-sh/tamga-java/commit/99d317506c881e5c8b568592bc6bd74ac75d00b1))
* correct the DEAD heartbeat guidance and pin the ping loop ([a9dbe49](https://github.com/tamga-sh/tamga-java/commit/a9dbe492be57f935c945a7578709efc0e1a795fd))
* correct the heartbeat window claim without overpromising the scheduler ([d61619b](https://github.com/tamga-sh/tamga-java/commit/d61619bf8db6529f5edda18c3dc9b0d951cd0b1a))
* cover the new endpoint surface with tests ([3d92349](https://github.com/tamga-sh/tamga-java/commit/3d923496b6c6e4d9f522ab1e5db6c01fee50b542))
* document the new endpoint surface and the findings behind it ([a160207](https://github.com/tamga-sh/tamga-java/commit/a160207283e7fbbb7bc78cce35b3b0a156d44cad))
* name the machine page-size constant after whose default it is ([8afe244](https://github.com/tamga-sh/tamga-java/commit/8afe244e620836a8dd6d1bd4e7dc6bbe1a8b6133))
* pin the interval floor against the server's truncating liveness rule ([7ebb95e](https://github.com/tamga-sh/tamga-java/commit/7ebb95ed8e22e68664c4979e591bab3fce30abbe))
* pin the strict base64 decoder and correct two overstated claims ([03d8857](https://github.com/tamga-sh/tamga-java/commit/03d8857b08f4cd3f0dcda19cf1b795d0c5358c1a))
* raise every heartbeat interval clamp to a one-second floor ([1280bfb](https://github.com/tamga-sh/tamga-java/commit/1280bfbf0f57ceca735001e2d30627a929dfdcc3))
* read machine files the way the server actually writes them ([7c631d3](https://github.com/tamga-sh/tamga-java/commit/7c631d3e48c33908558f64ade586762b5a372d4e))
* read machine files the way the server actually writes them ([afa5285](https://github.com/tamga-sh/tamga-java/commit/afa5285a2221550be4eb538afbfa11d4bac58a33))
* record the interval floor and what it costs per window ([94da1f6](https://github.com/tamga-sh/tamga-java/commit/94da1f66fd55d1386ad71346defd391bb9c33781))
* record why licence-scoped fingerprint recovery is sufficient ([328ce1e](https://github.com/tamga-sh/tamga-java/commit/328ce1e784b9497d42cd222d6079cd5abf865453))
* reframe the DEAD guidance on the mechanism, and scope the window per route ([518acbf](https://github.com/tamga-sh/tamga-java/commit/518acbf7d85d481ad3894b2d07975f4e0205744c))
* rename the heartbeat loop tests off the retired DEAD-from-a-ping premise ([01432d2](https://github.com/tamga-sh/tamga-java/commit/01432d2d19386d4d7767bc06bb0abb5c334ff523))
* snapshot the tick list under its monitor before asserting on it ([22b0a3f](https://github.com/tamga-sh/tamga-java/commit/22b0a3fdb0ee0a007035ddc58a6cc6a559587a38))

## [1.3.0](https://github.com/tamga-sh/tamga-java/compare/v1.2.2...v1.3.0) (2026-08-20)


### Features

* **client:** implement the HTTP API client ([#32](https://github.com/tamga-sh/tamga-java/issues/32)) ([1378f40](https://github.com/tamga-sh/tamga-java/commit/1378f40cadf95bb69a4907ef96c336a43cb1c47c))

## [1.2.2](https://github.com/tamga-sh/tamga-java/compare/v1.2.1...v1.2.2) (2026-08-18)


### Bug Fixes

* **ci:** open release PRs with a GitHub App token so required checks run ([#26](https://github.com/tamga-sh/tamga-java/issues/26)) ([b57b322](https://github.com/tamga-sh/tamga-java/commit/b57b322cdd307971f733c9a4039c31674092484a))

## [1.2.1](https://github.com/tamga-sh/tamga-java/compare/v1.2.0...v1.2.1) (2026-08-18)


### Bug Fixes

* correct SDK documentation and align package metadata ([14e94d5](https://github.com/tamga-sh/tamga-java/commit/14e94d578cc6b159ded2436308a8c8aa1d04b1d7))

## [1.2.0](https://github.com/tamga-sh/tamga-java/compare/v1.1.1...v1.2.0) (2026-08-13)


### Bug Fixes

* strip leading v from the published Maven Central version string ([76f4169](https://github.com/tamga-sh/tamga-java/commit/76f41690d9807a0c15151924f77f639a8c9c2ccc))


### Miscellaneous Chores

* set explicit release version ([165a6b2](https://github.com/tamga-sh/tamga-java/commit/165a6b23dee26e0401bb21fabe367069c683eee9))

## [1.1.1](https://github.com/tamga-sh/tamga-java/compare/v1.1.0...v1.1.1) (2026-08-13)


### Bug Fixes

* broken NaiveKey javadoc references blocking Maven Central publish ([4cf6923](https://github.com/tamga-sh/tamga-java/commit/4cf69236e31b3302da895c6d1ad96b9d61e63eeb))

## [1.1.0](https://github.com/tamga-sh/tamga-java/compare/v1.0.1...v1.1.0) (2026-08-13)


### Features

* license-file HKDF + offline format v2 ([9014cf6](https://github.com/tamga-sh/tamga-java/commit/9014cf62a0490a54e66bac1ef7757253aeedbf53))


### Bug Fixes

* auto-release Maven Central deployments instead of leaving them pending ([bfcb93f](https://github.com/tamga-sh/tamga-java/commit/bfcb93f0820e99dad95c96727488f09dc200bf83))

## [1.0.1](https://github.com/tamga-sh/tamga-java/compare/v1.0.0...v1.0.1) (2026-08-12)


### Bug Fixes

* chain Maven Central publish off release-please's own outputs ([4fda5c9](https://github.com/tamga-sh/tamga-java/commit/4fda5c9d5a3800be0759f6f4ee455f3a52206e96))
* remove redundant withSourcesJar/withJavadocJar causing publish failure ([4569ca3](https://github.com/tamga-sh/tamga-java/commit/4569ca3b1afa017490f0115a57af64aa8b7fdb63))

## 1.0.0 (2026-08-12)


### Features

* pivot from tamga-c JNI binding to native Java crypto reimplementation ([9fe1ff4](https://github.com/tamga-sh/tamga-java/commit/9fe1ff41706e4f010a826b9990970c61161ece4a))
* scaffold project structure ([29ccb1d](https://github.com/tamga-sh/tamga-java/commit/29ccb1d145b957eea083ce24141cc4c4bf71e981))


### Bug Fixes

* explicitly use bash for the doc-only detection step on Windows ([4207f19](https://github.com/tamga-sh/tamga-java/commit/4207f192672ac285b731d44a15b40bfeb82460a0))
* replace dorny/paths-filter with a direct git diff for doc-only detection ([8d26e75](https://github.com/tamga-sh/tamga-java/commit/8d26e755c38f6e58194c6d03db4609eb906b7754))
* replace dorny/paths-filter with a direct git diff for doc-only detection ([9418f88](https://github.com/tamga-sh/tamga-java/commit/9418f88d1fa8fb7434549a716841932dbcefed3f))
* skip Checkstyle/SpotBugs/coverage gate in CI for doc-only PRs ([be83106](https://github.com/tamga-sh/tamga-java/commit/be8310670e3f1c30aad0eeda4d7e15f5cab72b0e))
* skip Checkstyle/SpotBugs/coverage gate in CI for doc-only PRs ([368b2fc](https://github.com/tamga-sh/tamga-java/commit/368b2fc06e5a2e0aa43909a189a3f0cb9b6d498f))
