# Changelog

## [1.9.0](https://github.com/tamga-sh/tamga-go/compare/v1.8.0...v1.9.0) (2026-12-28)


### Features

* add release listing and reads and the package upgrade check for container images ([#63](https://github.com/tamga-sh/tamga-go/issues/63)) ([34a9b3b](https://github.com/tamga-sh/tamga-go/commit/34a9b3ba55a621de85a527b5b9e3aa4d7786a7b0))
* add verified downloads, installation identity and heartbeat sequence ([#61](https://github.com/tamga-sh/tamga-go/issues/61)) ([55f1552](https://github.com/tamga-sh/tamga-go/commit/55f1552d09133646bed83a02c3f6fec8a0f8164e))

## [1.8.0](https://github.com/tamga-sh/tamga-go/compare/v1.7.1...v1.8.0) (2026-12-15)


### Features

* offline (air-gapped) activation with tor1 requests and signed bundles ([#57](https://github.com/tamga-sh/tamga-go/issues/57)) ([e136ef7](https://github.com/tamga-sh/tamga-go/commit/e136ef7979d30b88e46471c535ebedc57cd0e1e5))


### Bug Fixes

* offline G-INT follow-ups (receipt voiding, per-SDK state file name, request field limits, recovery docs) ([2e384bc](https://github.com/tamga-sh/tamga-go/commit/2e384bca1834c2f6e7b142cf5ef992e9da7250df))

## [1.7.1](https://github.com/tamga-sh/tamga-go/compare/v1.7.0...v1.7.1) (2026-12-11)


### Features

* **testing:** add tamgatest, a test-only ML-DSA-87 signer and artefact builders ([#55](https://github.com/tamga-sh/tamga-go/issues/55)) ([6635187](https://github.com/tamga-sh/tamga-go/commit/66351879b15c04749f28f7f0cfef89b6595a4013))

## [1.7.0](https://github.com/tamga-sh/tamga-go/compare/v1.6.0...v1.7.0) (2026-12-10)


### Features

* verify signatures with ML-DSA-87 under per-format FIPS 204 contexts ([#53](https://github.com/tamga-sh/tamga-go/issues/53)) ([83ffdc3](https://github.com/tamga-sh/tamga-go/commit/83ffdc303c951432b3bb6180b642452df5670620))

## [1.6.0](https://github.com/tamga-sh/tamga-go/compare/v1.5.0...v1.6.0) (2026-12-05)


### Features

* **machines:** model the server's fingerprint provenance and rating ([#51](https://github.com/tamga-sh/tamga-go/issues/51)) ([4f37601](https://github.com/tamga-sh/tamga-go/commit/4f3760197245ea0c3c8eea233466fefd5c5a0f9e))

## [1.5.0](https://github.com/tamga-sh/tamga-go/compare/v1.4.1...v1.5.0) (2026-12-02)


### Features

* hardware fingerprint detection ([#49](https://github.com/tamga-sh/tamga-go/issues/49)) ([f75594a](https://github.com/tamga-sh/tamga-go/commit/f75594a4eda9d29b2045019237cf42d392c5021b))

## [1.4.1](https://github.com/tamga-sh/tamga-go/compare/v1.4.0...v1.4.1) (2026-12-01)


### Bug Fixes

* signed replies ask for identity encoding; model BODY_INVALID ([#46](https://github.com/tamga-sh/tamga-go/issues/46)) ([e4a75aa](https://github.com/tamga-sh/tamga-go/commit/e4a75aa5fd334d143e5bb88ea4f0b8d42550babc))

## [1.4.0](https://github.com/tamga-sh/tamga-go/compare/v1.3.0...v1.4.0) (2026-12-01)


### Features

* require license_id and policy_id on every verified machine file; Go 1.26 floor, x/crypto 0.59.0 ([#42](https://github.com/tamga-sh/tamga-go/issues/42)) ([433fbe2](https://github.com/tamga-sh/tamga-go/commit/433fbe23550ade8e3a5fc8f045b1194885cbd3ac))

## [1.3.0](https://github.com/tamga-sh/tamga-go/compare/v1.2.7...v1.3.0) (2026-11-30)


### Features

* security hardening (product binding, signed responses, offline checks) ([#40](https://github.com/tamga-sh/tamga-go/issues/40)) ([0c61499](https://github.com/tamga-sh/tamga-go/commit/0c61499317cd439fb5b87bdce4e2fd07c91b29f5))


### Bug Fixes

* bound response bodies, refuse credential-leaking redirects, pin patched Go toolchain ([#39](https://github.com/tamga-sh/tamga-go/issues/39)) ([2461961](https://github.com/tamga-sh/tamga-go/commit/2461961af40e237c1eb5c84c948719749650711a))

## [1.2.7](https://github.com/tamga-sh/tamga-go/compare/v1.2.6...v1.2.7) (2026-09-12)


### Bug Fixes

* **entitlement:** replace global uses/max_uses with per-entitlement meters ([#34](https://github.com/tamga-sh/tamga-go/issues/34)) ([07bab48](https://github.com/tamga-sh/tamga-go/commit/07bab48ef3fada473010044cce7ac11df4a5671a))

## [1.2.6](https://github.com/tamga-sh/tamga-go/compare/v1.2.5...v1.2.6) (2026-09-05)


### Bug Fixes

* **checkout:** reject a fast-path machine whose fingerprint doesn't match ([96b97fd](https://github.com/tamga-sh/tamga-go/commit/96b97fdfc2daa8c7f3cd9990c6cc81f161217518))
* D16/D17/D18 hardening and the API-patch fallout (1.2.6) ([a0c33f8](https://github.com/tamga-sh/tamga-go/commit/a0c33f8bb0828d54df67ffca15e0aa9bffca00a0))
* decode numeric error status, type the alg and decryption failures, and adopt the machine a 409 names ([0e35953](https://github.com/tamga-sh/tamga-go/commit/0e35953597adf0985e6f4d417f193ff35dcc39ee))

## [1.2.5](https://github.com/tamga-sh/tamga-go/compare/v1.2.4...v1.2.5) (2026-08-21)


### Bug Fixes

* canonicalise a fingerprint so one machine cannot hold three seats ([a24f683](https://github.com/tamga-sh/tamga-go/commit/a24f68337ffdc58793a05da44207072eb3693ae8))
* reach an artifact's bytes without handing storage the licence key ([dbfbefc](https://github.com/tamga-sh/tamga-go/commit/dbfbefc817b509ae6b47faa8278d2c9476ba6e60))
* three things an embedded client could not do, or could silently get wrong ([3c01727](https://github.com/tamga-sh/tamga-go/commit/3c01727a1c68f4adf3988819c52df209ab402251))
* verify offline files against the key set their kid names ([4d7ae63](https://github.com/tamga-sh/tamga-go/commit/4d7ae63e16153398b47a6a22a1b4b822e3dab485))

## [1.2.4](https://github.com/tamga-sh/tamga-go/compare/v1.2.3...v1.2.4) (2026-08-21)


### Bug Fixes

* stop claiming the rate-limit headers are never set ([5fa64bc](https://github.com/tamga-sh/tamga-go/commit/5fa64bcb2c7206bfea035efa4dd787d1b267bb3f))
* stop claiming the rate-limit headers are never set ([7783bfe](https://github.com/tamga-sh/tamga-go/commit/7783bfe13ba0ea3c4da93be1a731cf42de109432))

## [1.2.3](https://github.com/tamga-sh/tamga-go/compare/v1.2.2...v1.2.3) (2026-08-21)


### Bug Fixes

* add the auto-update check this SDK was told did not exist ([7379f55](https://github.com/tamga-sh/tamga-go/commit/7379f55af2c6d587ae1e4faf38ccf074766ae2b5))
* add the health probe, and send it with no credential ([3588552](https://github.com/tamga-sh/tamga-go/commit/358855243c9a5663e20d47e641e4689bd84916ba))
* add the missing endpoint surface (M4 code half, M10, M11, M21, M24, M26, M36) ([02bf2c7](https://github.com/tamga-sh/tamga-go/commit/02bf2c7a8656f85565232d0988b07127ca6510ee))
* add the missing process list and delete calls ([90e359a](https://github.com/tamga-sh/tamga-go/commit/90e359a3040ec270563efa52b98833f0a0ae860e))
* align the SDK with the current tamga-api server contract ([79b159c](https://github.com/tamga-sh/tamga-go/commit/79b159c70422f1d27d886e756e1eb247e4437110))
* align the SDK with the current tamga-api server contract ([31599ec](https://github.com/tamga-sh/tamga-go/commit/31599ec1d6022ddae3df3d514b3338def8a99ed3))
* correct an unauthenticated-alg comment and satisfy the linters ([4d03823](https://github.com/tamga-sh/tamga-go/commit/4d03823c16f1cd9dce7d0db0ca9ab1dd03959dac))
* correct the DEAD heartbeat-status guidance and pin the ping loop ([0105315](https://github.com/tamga-sh/tamga-go/commit/0105315e91ec43b8a4179eb9dab0781201b138f6))
* correct the heartbeat window as policy-driven, not a hardcoded 600s ([9c6c16c](https://github.com/tamga-sh/tamga-go/commit/9c6c16c4c658cde743891462db274ef65698ebee))
* cover the error and boundary paths of the new endpoint surface ([78fcf2f](https://github.com/tamga-sh/tamga-go/commit/78fcf2f4e580ff394c37f4b011cecc34716ceaa3))
* **docs:** correct four claims the new endpoints falsified ([7cbf2b3](https://github.com/tamga-sh/tamga-go/commit/7cbf2b36b203b4589fa8ab38f408c5cef0fab7ac))
* **docs:** correct the public-key encodings the API actually publishes ([d0568e0](https://github.com/tamga-sh/tamga-go/commit/d0568e00b7a97693c7373d27f5ea68656869259c))
* expose the machine read and update routes the SDK never called ([5e9474f](https://github.com/tamga-sh/tamga-go/commit/5e9474f04ab7a2da8d55c30993f0abdf6d600c33))
* floor heartbeat intervals at one second, not merely at non-positive ([aedccd4](https://github.com/tamga-sh/tamga-go/commit/aedccd4598815109822d2caec43e03b58eca7772))
* narrow the DEAD unreachability claim to the heartbeat routes ([1327846](https://github.com/tamga-sh/tamga-go/commit/1327846f77f7838c786e8020a02e025496188300))
* pin WithHTTPClient against a future timeout backfill in New ([a9cb86a](https://github.com/tamga-sh/tamga-go/commit/a9cb86a55712c567c293c80aafb2366738db7462))
* read the heartbeat window from the policy instead of assuming 600s ([1d440a4](https://github.com/tamga-sh/tamga-go/commit/1d440a4d759877e314e94dead16bb4dc53ba1411))
* state the heartbeat loop rule by status, not by DEAD ([d53a4ad](https://github.com/tamga-sh/tamga-go/commit/d53a4ad56317d9f5eb8c26a8a487c3c044e998c7))
* verify machine files against the server's v2 wire format ([da01582](https://github.com/tamga-sh/tamga-go/commit/da01582744030322464f2e78248ca0b0ba0ba6fe))
* verify machine files against the server's v2 wire format ([488a401](https://github.com/tamga-sh/tamga-go/commit/488a4012f839a628096b84026d9678f0ff72acf1))

## [1.2.2](https://github.com/tamga-sh/tamga-go/compare/v1.2.1...v1.2.2) (2026-08-18)


### Bug Fixes

* open release PRs with a GitHub App token and report the released version in the User-Agent ([#18](https://github.com/tamga-sh/tamga-go/issues/18)) ([f60dd25](https://github.com/tamga-sh/tamga-go/commit/f60dd25c0845141e8dbc9db7c7000f2d94d4b490))

## [1.2.1](https://github.com/tamga-sh/tamga-go/compare/v1.2.0...v1.2.1) (2026-08-18)


### Bug Fixes

* correct SDK documentation and align package metadata ([4f929a1](https://github.com/tamga-sh/tamga-go/commit/4f929a19cd582dbdcbc8b55a220d5a3107a465cc))

## [1.2.0](https://github.com/tamga-sh/tamga-go/compare/v1.1.0...v1.2.0) (2026-08-13)


### Features

* implement client/transport, license, machine, entitlement, and error/policy sections ([7f5b81f](https://github.com/tamga-sh/tamga-go/commit/7f5b81f81cb71663053c1f4093f4955aa4f5034f))
* implement license checkout crypto verification ([ee320d4](https://github.com/tamga-sh/tamga-go/commit/ee320d4b41c330a2223557c5256cc4a4f46c10dd))
* implement machine checkout crypto verification ([ab195e0](https://github.com/tamga-sh/tamga-go/commit/ab195e0b2ba5798686be559503c7d074e2e9a304))
* implement machine offline proof generate/verify ([0a0d6c0](https://github.com/tamga-sh/tamga-go/commit/0a0d6c074c969025e6170e95faf0f841e2b852b0))
* SDK v2 security contract — license-file HKDF, offline format v2, HTTP 429 handling ([cf9ad3e](https://github.com/tamga-sh/tamga-go/commit/cf9ad3e670240f6dcbcab06f5b0cc63b71f1a055))


### Bug Fixes

* address code-review findings in path escaping, machine activation, and heartbeat scheduler ([37d8617](https://github.com/tamga-sh/tamga-go/commit/37d86176db4359a903a4ec4db4bd39d58eae71fe))
* **ci:** only run the coverage-floor gate on the ubuntu leg ([7c786ad](https://github.com/tamga-sh/tamga-go/commit/7c786ad57dd91a5a2104b9dcb6b1b24bc09e38d1))
* **ci:** upgrade golangci-lint-action to v7 for v2 config support ([f9604be](https://github.com/tamga-sh/tamga-go/commit/f9604be59ad908afc5d0c3fb5b5f82615c71caf1))
* **ci:** use external linkmode for go test on macos-latest ([1e38cf2](https://github.com/tamga-sh/tamga-go/commit/1e38cf2d5a11ca8c058c41ff9536d97dca5243ce))
* enforce P-256 curve in VerifyECDSA (curve-confusion vulnerability) ([5421ba6](https://github.com/tamga-sh/tamga-go/commit/5421ba60f8ac693abc2e4b9f42ef7e1c5654338f))
* enforce P-256 curve in VerifyECDSA (curve-confusion vulnerability) ([49a1410](https://github.com/tamga-sh/tamga-go/commit/49a141020b0b2c687eed0689fd4d4cd0dfa04dfb))
* stop prefixing release tags with the package name ([b8c3ae0](https://github.com/tamga-sh/tamga-go/commit/b8c3ae0b799d4f7061a295867dec5137ce8b82a8))


### Miscellaneous Chores

* set explicit release version ([254d996](https://github.com/tamga-sh/tamga-go/commit/254d99623f5ed31f61fc17412d512a6403efbda6))

## [1.1.0](https://github.com/tamga-sh/tamga-go/compare/tamga-go-v1.0.1...tamga-go-v1.1.0) (2026-08-13)


### Features

* SDK v2 security contract — license-file HKDF, offline format v2, HTTP 429 handling ([cf9ad3e](https://github.com/tamga-sh/tamga-go/commit/cf9ad3e670240f6dcbcab06f5b0cc63b71f1a055))

## [1.0.1](https://github.com/tamga-sh/tamga-go/compare/tamga-go-v1.0.0...tamga-go-v1.0.1) (2026-08-12)


### Bug Fixes

* enforce P-256 curve in VerifyECDSA (curve-confusion vulnerability) ([5421ba6](https://github.com/tamga-sh/tamga-go/commit/5421ba60f8ac693abc2e4b9f42ef7e1c5654338f))
* enforce P-256 curve in VerifyECDSA (curve-confusion vulnerability) ([49a1410](https://github.com/tamga-sh/tamga-go/commit/49a141020b0b2c687eed0689fd4d4cd0dfa04dfb))

## 1.0.0 (2026-08-11)


### Features

* implement client/transport, license, machine, entitlement, and error/policy sections ([7f5b81f](https://github.com/tamga-sh/tamga-go/commit/7f5b81f81cb71663053c1f4093f4955aa4f5034f))
* implement license checkout crypto verification ([ee320d4](https://github.com/tamga-sh/tamga-go/commit/ee320d4b41c330a2223557c5256cc4a4f46c10dd))
* implement machine checkout crypto verification ([ab195e0](https://github.com/tamga-sh/tamga-go/commit/ab195e0b2ba5798686be559503c7d074e2e9a304))
* implement machine offline proof generate/verify ([0a0d6c0](https://github.com/tamga-sh/tamga-go/commit/0a0d6c074c969025e6170e95faf0f841e2b852b0))


### Bug Fixes

* address code-review findings in path escaping, machine activation, and heartbeat scheduler ([37d8617](https://github.com/tamga-sh/tamga-go/commit/37d86176db4359a903a4ec4db4bd39d58eae71fe))
* **ci:** only run the coverage-floor gate on the ubuntu leg ([7c786ad](https://github.com/tamga-sh/tamga-go/commit/7c786ad57dd91a5a2104b9dcb6b1b24bc09e38d1))
* **ci:** upgrade golangci-lint-action to v7 for v2 config support ([f9604be](https://github.com/tamga-sh/tamga-go/commit/f9604be59ad908afc5d0c3fb5b5f82615c71caf1))
* **ci:** use external linkmode for go test on macos-latest ([1e38cf2](https://github.com/tamga-sh/tamga-go/commit/1e38cf2d5a11ca8c058c41ff9536d97dca5243ce))

## Changelog

All notable changes to this project are documented in this file, which is maintained
automatically by [release-please](https://github.com/googleapis/release-please) from
[Conventional Commits](https://www.conventionalcommits.org/) on `main` — see
[`CONTRIBUTING.md`](CONTRIBUTING.md) and [`.github/workflows/release.yml`](.github/workflows/release.yml).

No release has been published yet.
