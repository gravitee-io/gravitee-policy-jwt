# [8.2.0](https://github.com/gravitee-io/gravitee-policy-jwt/compare/8.1.11...8.2.0) (2026-12-18)


### Features

* **jwt:** resolve authorization servers and audiences with Gravitee EL ([2ab84e8](https://github.com/gravitee-io/gravitee-policy-jwt/commit/2ab84e805ae9ccee909d332f7de6d7c697c39a9d))

## [8.1.11](https://github.com/gravitee-io/gravitee-policy-jwt/compare/8.1.10...8.1.11) (2026-12-17)


### Bug Fixes

* **jwt:** accept whitespace around configured audiences and issuers on save ([d47e711](https://github.com/gravitee-io/gravitee-policy-jwt/commit/d47e711f26ee1e0b4cee68d8d34fc00400e9098b))
* **jwt:** leave a token from an unlisted issuer to the API's other plans ([242e3f5](https://github.com/gravitee-io/gravitee-policy-jwt/commit/242e3f55d132fc232cd7ecf4c9688545b851ba10))

## [8.1.10](https://github.com/gravitee-io/gravitee-policy-jwt/compare/8.1.9...8.1.10) (2026-12-15)


### Bug Fixes

* **jwt:** validate JWKS and revocation list certificates by default, add TLS options ([4fa9614](https://github.com/gravitee-io/gravitee-policy-jwt/commit/4fa96144b46be2aa5d45010dcfe89ecad88c5761))

## [8.1.9](https://github.com/gravitee-io/gravitee-policy-jwt/compare/8.1.8...8.1.9) (2026-12-15)


### Bug Fixes

* reject tokens whose issuer or audience the plan does not accept ([#192](https://github.com/gravitee-io/gravitee-policy-jwt/issues/192)) ([d6d5364](https://github.com/gravitee-io/gravitee-policy-jwt/commit/d6d5364e708c352bca605703120897c3732a146d))

## [8.1.8](https://github.com/gravitee-io/gravitee-policy-jwt/compare/8.1.7...8.1.8) (2026-12-03)


### Bug Fixes

* **jwt:** refine validated claims caching ([aaf5383](https://github.com/gravitee-io/gravitee-policy-jwt/commit/aaf5383e1710249a6111856e950fc97335f27b1e))

## [8.1.7](https://github.com/gravitee-io/gravitee-policy-jwt/compare/8.1.6...8.1.7) (2026-12-03)


### Bug Fixes

* **jwt:** validate gateway key material ([7398d4f](https://github.com/gravitee-io/gravitee-policy-jwt/commit/7398d4f52afee71fe25f5a5cd1d817efad60d847))

## [8.1.6](https://github.com/gravitee-io/gravitee-policy-jwt/compare/8.1.5...8.1.6) (2026-12-02)


### Bug Fixes

* **jwt:** record the subscription when a token is only expired ([9c1678b](https://github.com/gravitee-io/gravitee-policy-jwt/commit/9c1678b21c6d28c09bd627da16f886731cd0027b))

## [8.1.5](https://github.com/gravitee-io/gravitee-policy-jwt/compare/8.1.4...8.1.5) (2026-12-01)


### Bug Fixes

* use HttpHeaders.headers() instead of HeadersMultiMap removed in Vert.x 5.2 ([32b0994](https://github.com/gravitee-io/gravitee-policy-jwt/commit/32b0994440ec99947768d6fe7fb098c8e84a26f8))

## [8.1.4](https://github.com/gravitee-io/gravitee-policy-jwt/compare/8.1.3...8.1.4) (2026-11-30)


### Bug Fixes

* share and briefly remember failed JWKS retrievals to fail fast and log them ([ec1237e](https://github.com/gravitee-io/gravitee-policy-jwt/commit/ec1237ed9847430711ef05d5139457a40ec051db))

## [8.1.3](https://github.com/gravitee-io/gravitee-policy-jwt/compare/8.1.2...8.1.3) (2026-10-21)


### Bug Fixes

* **jwks:** recover from a closed shared client and size its pool ([4c7a0ab](https://github.com/gravitee-io/gravitee-policy-jwt/commit/4c7a0ab55c66ee7c92c555f4a6c8a9af5ed9f072))
* **jwks:** reuse a shared http client instead of one per fetch ([a19e69e](https://github.com/gravitee-io/gravitee-policy-jwt/commit/a19e69eefc93b0a183348e20ebd54f74465dd8e2))

## [8.1.2](https://github.com/gravitee-io/gravitee-policy-jwt/compare/8.1.1...8.1.2) (2026-10-16)


### Bug Fixes

* **jwt:** advertise a resource metadata url the gateway routes for non mcp proxy apis ([eec51e3](https://github.com/gravitee-io/gravitee-policy-jwt/commit/eec51e3cd6b6836670e22260ed1aa6b91f6b7260))

## [8.1.1](https://github.com/gravitee-io/gravitee-policy-jwt/compare/8.1.0...8.1.1) (2026-10-06)


### Bug Fixes

* **deps:** bump gravitee-apim to 4.12.21 ([fe7026d](https://github.com/gravitee-io/gravitee-policy-jwt/commit/fe7026d2ce2382fe30a33b1c2242a51b43517d7b))

# [8.1.0](https://github.com/gravitee-io/gravitee-policy-jwt/compare/8.0.0...8.1.0) (2026-08-18)


### Features

* **jwt:** enforce required scopes and generalize protected resource metadata ([97e6cca](https://github.com/gravitee-io/gravitee-policy-jwt/commit/97e6cca6d91d99f1577af13ed999efe6e0d294a9))
* make the jwt plan mcp compliant ([ccfaf84](https://github.com/gravitee-io/gravitee-policy-jwt/commit/ccfaf84cf1c479b6f99ef2321abeb5e0e96872b1))

# [8.0.0](https://github.com/gravitee-io/gravitee-policy-jwt/compare/7.0.4...8.0.0) (2026-06-24)


### Bug Fixes

* bump apim dependency to 4.12.0-milestone.1 ([2e984b0](https://github.com/gravitee-io/gravitee-policy-jwt/commit/2e984b0f40f54ad8f11eb10a45c5b64ff8d3440f))
* disabled token validation with typ jws ([c7f4918](https://github.com/gravitee-io/gravitee-policy-jwt/commit/c7f4918131f78b4ea783390fb0fa7d7170e07ec3))


### chore

* update project to use vert.x 5 ([ae8ad74](https://github.com/gravitee-io/gravitee-policy-jwt/commit/ae8ad74500c446350e3147779e9ab571813ddd7e))


### Features

* **jwt:** support dot-notation nested claim paths for clientIdClaim and userClaim ([#173](https://github.com/gravitee-io/gravitee-policy-jwt/issues/173)) ([35301d0](https://github.com/gravitee-io/gravitee-policy-jwt/commit/35301d015eb7fffab532c5b5f53652ce7514d530))


### BREAKING CHANGES

* requires APIM 4.12 and Vert.x 5

## [7.0.4](https://github.com/gravitee-io/gravitee-policy-jwt/compare/7.0.3...7.0.4) (2026-06-04)


### Bug Fixes

* disabled token validation with typ jws ([3e44577](https://github.com/gravitee-io/gravitee-policy-jwt/commit/3e44577d272d2b9a5f8ce56b81cd6e95bfc575af))

## [7.0.3](https://github.com/gravitee-io/gravitee-policy-jwt/compare/7.0.2...7.0.3) (2026-04-22)


### Reverts

* Revert "fix(jwt): support WWW-Authenticate header" ([a665e29](https://github.com/gravitee-io/gravitee-policy-jwt/commit/a665e299fbd5d3f2e812abfd9315890bb0d3b0cb))

## [7.0.2](https://github.com/gravitee-io/gravitee-policy-jwt/compare/7.0.1...7.0.2) (2026-04-09)


### Bug Fixes

* **jwt:** support WWW-Authenticate header ([291887e](https://github.com/gravitee-io/gravitee-policy-jwt/commit/291887eb24fbd0597f38f915dd997a792a46afde))

## [7.0.1](https://github.com/gravitee-io/gravitee-policy-jwt/compare/7.0.0...7.0.1) (2026-03-11)


### Bug Fixes

* calculate right maxLifeTime for kafka oauthbearer ([d508c39](https://github.com/gravitee-io/gravitee-policy-jwt/commit/d508c3964d9497fd695c9e141eef3d4bd82430ab))
* remove little perf improvement ([daead0e](https://github.com/gravitee-io/gravitee-policy-jwt/commit/daead0e0495a4d6848b46f997eba756216a2a917))

# [7.0.0](https://github.com/gravitee-io/gravitee-policy-jwt/compare/6.2.1...7.0.0) (2025-11-28)


### Bug Fixes

* add cause to interruptUnauthorized ([bddd2ca](https://github.com/gravitee-io/gravitee-policy-jwt/commit/bddd2cac69c13e17b85887736804a41fff6a1e01))
* bump APIM to 4.9.0 ([07b2dcc](https://github.com/gravitee-io/gravitee-policy-jwt/commit/07b2dcc5706fdb218e2f4a23d8a8a7a0f5a0563f))
* propagate exceptions to properly handle them with interrupt ([00b2a46](https://github.com/gravitee-io/gravitee-policy-jwt/commit/00b2a469228483d555c312a5b8561d5a936cdb89))


### Features

* include cause throwable in the execution failure ([216fa2a](https://github.com/gravitee-io/gravitee-policy-jwt/commit/216fa2a23f23f1a59f85d9f5d05f8f7850c13a7c))


### BREAKING CHANGES

* requires APIM version 4.9.0 or later

## [6.2.1](https://github.com/gravitee-io/gravitee-policy-jwt/compare/6.2.0...6.2.1) (2025-11-10)


### Performance Improvements

* cache token parsing and validation ([a14b778](https://github.com/gravitee-io/gravitee-policy-jwt/commit/a14b778c4bf19b8285b1e7124159fdf2245c2f88))

# [6.2.0](https://github.com/gravitee-io/gravitee-policy-jwt/compare/6.1.5...6.2.0) (2025-08-08)


### Bug Fixes

* migrate to generated docs ([91b95a3](https://github.com/gravitee-io/gravitee-policy-jwt/commit/91b95a384b202c953df342d9787c02e5c05e4a4b))


### Features

* revocation list ([7e72715](https://github.com/gravitee-io/gravitee-policy-jwt/commit/7e72715837d41d82040fa462eb72e4c96c2fec38))

## [6.1.5](https://github.com/gravitee-io/gravitee-policy-jwt/compare/6.1.4...6.1.5) (2025-07-17)


### Bug Fixes

* Add support for trust_all ([6e292c1](https://github.com/gravitee-io/gravitee-policy-jwt/commit/6e292c1732aff58b0243c5fc2be3abd637c1c8c9))

## [6.1.4](https://github.com/gravitee-io/gravitee-policy-jwt/compare/6.1.3...6.1.4) (2025-07-01)


### Bug Fixes

* bump gravitee-parent ([164afa8](https://github.com/gravitee-io/gravitee-policy-jwt/commit/164afa8b95fa74efbe30f150465848b1346454d6))
* condition `.metrics()` use only if ctx is http ([acd3f04](https://github.com/gravitee-io/gravitee-policy-jwt/commit/acd3f0435de83e8204d722df41dae0fc7bf897ff))

## [6.1.3](https://github.com/gravitee-io/gravitee-policy-jwt/compare/6.1.2...6.1.3) (2025-06-30)


### Bug Fixes

* condition `.metrics()` use only if ctx is http ([cac9b37](https://github.com/gravitee-io/gravitee-policy-jwt/commit/cac9b37038bf0e19b1b7032d05c4af66385d322a))

## [6.1.2](https://github.com/gravitee-io/gravitee-policy-jwt/compare/6.1.1...6.1.2) (2025-03-27)


### Bug Fixes

* follow http redirect on v2 api ([ca861ce](https://github.com/gravitee-io/gravitee-policy-jwt/commit/ca861ce0b95acc842933d7e103c2dcf2bc73447b))

## [6.1.1](https://github.com/gravitee-io/gravitee-policy-jwt/compare/6.1.0...6.1.1) (2025-03-13)


### Bug Fixes

* Properly resolve property value ([723382d](https://github.com/gravitee-io/gravitee-policy-jwt/commit/723382de91a580d5cf6be5d762ac9965579934f0))

# [6.1.0](https://github.com/gravitee-io/gravitee-policy-jwt/compare/6.0.0...6.1.0) (2025-03-10)


### Features

* add option to follow http redirects ([a5efe2e](https://github.com/gravitee-io/gravitee-policy-jwt/commit/a5efe2e3d9645a3c039b32f59063c6ccfca6d19d))

# [6.0.0](https://github.com/gravitee-io/gravitee-policy-jwt/compare/5.2.0...6.0.0) (2024-12-30)


### Bug Fixes

* **deps:** bump apim version ([7999be1](https://github.com/gravitee-io/gravitee-policy-jwt/commit/7999be10ad558c09feda4c2446ba72de081afaa5))
* invoke callback and complete on auth failure ([3f64243](https://github.com/gravitee-io/gravitee-policy-jwt/commit/3f64243e2455609057d4b947c11c623c2cefdf07))
* use provided version of nimbus lib ([7063db4](https://github.com/gravitee-io/gravitee-policy-jwt/commit/7063db42c55cd6bd8a3021502f0bfaf03ce02f12))


### Code Refactoring

* use new HttpSecurityPolicy and BaseExecutionContext interface ([8f6270f](https://github.com/gravitee-io/gravitee-policy-jwt/commit/8f6270f8f22e06c972c141d12c28433b5da2f34e))


### Features

* implement kafka security policy ([f1db2f1](https://github.com/gravitee-io/gravitee-policy-jwt/commit/f1db2f1818a8cc60f8dfeace66a2c5a8d57bd600))
* set a max value for kafka token lifetime ([9195623](https://github.com/gravitee-io/gravitee-policy-jwt/commit/9195623d3e7d3a0f2863ad0837f8cfcdb6295ea3))
* support custom token type header ([d08e658](https://github.com/gravitee-io/gravitee-policy-jwt/commit/d08e65834b2eaf111dc9bdeeaa54223160a10fa4))


### BREAKING CHANGES

* requires APIM 4.6+

# [6.0.0-alpha.5](https://github.com/gravitee-io/gravitee-policy-jwt/compare/6.0.0-alpha.4...6.0.0-alpha.5) (2024-12-30)


### Bug Fixes

* **deps:** bump apim version ([7999be1](https://github.com/gravitee-io/gravitee-policy-jwt/commit/7999be10ad558c09feda4c2446ba72de081afaa5))


### Features

* support custom token type header ([47e1918](https://github.com/gravitee-io/gravitee-policy-jwt/commit/47e19180b7cf95ca01172e0a844171c2a6ae141a))

# [6.0.0-alpha.4](https://github.com/gravitee-io/gravitee-policy-jwt/compare/6.0.0-alpha.3...6.0.0-alpha.4) (2024-11-29)


### Features

* set a max value for kafka token lifetime ([9195623](https://github.com/gravitee-io/gravitee-policy-jwt/commit/9195623d3e7d3a0f2863ad0837f8cfcdb6295ea3))

# [6.0.0-alpha.3](https://github.com/gravitee-io/gravitee-policy-jwt/compare/6.0.0-alpha.2...6.0.0-alpha.3) (2024-11-22)


### Bug Fixes

* invoke callback and complete on auth failure ([3f64243](https://github.com/gravitee-io/gravitee-policy-jwt/commit/3f64243e2455609057d4b947c11c623c2cefdf07))

# [6.0.0-alpha.2](https://github.com/gravitee-io/gravitee-policy-jwt/compare/6.0.0-alpha.1...6.0.0-alpha.2) (2024-11-13)


### Features

* support custom token type header ([d08e658](https://github.com/gravitee-io/gravitee-policy-jwt/commit/d08e65834b2eaf111dc9bdeeaa54223160a10fa4))

# [6.0.0-alpha.1](https://github.com/gravitee-io/gravitee-policy-jwt/compare/5.1.0...6.0.0-alpha.1) (2024-11-12)


### Bug Fixes

* use provided version of nimbus lib ([7063db4](https://github.com/gravitee-io/gravitee-policy-jwt/commit/7063db42c55cd6bd8a3021502f0bfaf03ce02f12))


### Code Refactoring

* use new HttpSecurityPolicy and BaseExecutionContext interface ([8f6270f](https://github.com/gravitee-io/gravitee-policy-jwt/commit/8f6270f8f22e06c972c141d12c28433b5da2f34e))


### Features

* implement kafka security policy ([f1db2f1](https://github.com/gravitee-io/gravitee-policy-jwt/commit/f1db2f1818a8cc60f8dfeace66a2c5a8d57bd600))


### BREAKING CHANGES

* requires APIM 4.6+

# [5.2.0](https://github.com/gravitee-io/gravitee-policy-jwt/compare/5.1.0...5.2.0) (2024-11-07)

### Features

* support custom token type header ([47e1918](https://github.com/gravitee-io/gravitee-policy-jwt/commit/47e19180b7cf95ca01172e0a844171c2a6ae141a))

# [5.1.0](https://github.com/gravitee-io/gravitee-policy-jwt/compare/5.0.0...5.1.0) (2024-10-25)


### Features

* make jwks url timeouts configurable ([9e45980](https://github.com/gravitee-io/gravitee-policy-jwt/commit/9e459800127bf93940f5b5c8494bab13250375e6))

# [5.0.0](https://github.com/gravitee-io/gravitee-policy-jwt/compare/4.1.5...5.0.0) (2024-07-31)


### chore

* **deps:** bump dependencies ([124d55a](https://github.com/gravitee-io/gravitee-policy-jwt/commit/124d55abdf053b47f00a41addcd0c661232c061a))


### BREAKING CHANGES

* **deps:** require APIM 4.4.x

## [4.1.5](https://github.com/gravitee-io/gravitee-policy-jwt/compare/4.1.4...4.1.5) (2024-07-31)


### Bug Fixes

* Revert do not use 4.1.4 with version lower or equal to 4.3.x => 4.1.x ([67d2208](https://github.com/gravitee-io/gravitee-policy-jwt/commit/67d22089b2601ddea8de0eaaac7c71b9dc9cd45c))

## [4.1.4](https://github.com/gravitee-io/gravitee-policy-jwt/compare/4.1.3...4.1.4) (2024-07-30)


### Bug Fixes

* **dependency:** VertxProxyOptionsUtils was moved to gravitee-node ([12f4e2a](https://github.com/gravitee-io/gravitee-policy-jwt/commit/12f4e2a29670a5cc588c06dd92aae5b73a998d29))

## [4.1.3](https://github.com/gravitee-io/gravitee-policy-jwt/compare/4.1.2...4.1.3) (2024-06-26)


### Bug Fixes

* **gateway-keys:** when using gateway keys resolverParameter should be ignored ([ce04d1b](https://github.com/gravitee-io/gravitee-policy-jwt/commit/ce04d1b6af1dab317830311cbdf184ef5f7967ac))

## [4.1.2](https://github.com/gravitee-io/gravitee-policy-jwt/compare/4.1.1...4.1.2) (2024-03-07)


### Bug Fixes

* **deps:** update bcprov-jdk15on to bcprov-jdk18on and bcpkix-jdk15on to bcpkix-jdk18on ([337dee2](https://github.com/gravitee-io/gravitee-policy-jwt/commit/337dee2e04e6eb747dca93752c650598933865a1))

## [4.1.1](https://github.com/gravitee-io/gravitee-policy-jwt/compare/4.1.0...4.1.1) (2023-09-12)


### Bug Fixes

* bump gravitee common version ([5040027](https://github.com/gravitee-io/gravitee-policy-jwt/commit/504002776dc9d0e80e448d498c5a90033c6ca794))

# [4.1.0](https://github.com/gravitee-io/gravitee-policy-jwt/compare/4.0.1...4.1.0) (2023-09-05)


### Features

* add new option allowing to check confirmation method ([3db2346](https://github.com/gravitee-io/gravitee-policy-jwt/commit/3db23464134d46d806308271f5090e19278e050c)), closes [x5t#S256](https://github.com/x5t/issues/S256)

## [4.0.1](https://github.com/gravitee-io/gravitee-policy-jwt/compare/4.0.0...4.0.1) (2023-07-20)


### Bug Fixes

* update policy description ([214983d](https://github.com/gravitee-io/gravitee-policy-jwt/commit/214983d64b5a50bfcefeb2291f958951072a770d))

# [4.0.0](https://github.com/gravitee-io/gravitee-policy-jwt/compare/3.2.0...4.0.0) (2023-07-18)


### Bug Fixes

* bump `gravitee-parent` to fix release on Maven Central ([e16c40a](https://github.com/gravitee-io/gravitee-policy-jwt/commit/e16c40a22ca97828c7803dfbda6dd2d0e2819f3c))
* bump dependencies versions ([0d3e4dd](https://github.com/gravitee-io/gravitee-policy-jwt/commit/0d3e4dd782cb13bb4b6f4c6b0f56d5ad9444a6b5))
* properly handle token extraction ([702458b](https://github.com/gravitee-io/gravitee-policy-jwt/commit/702458bb45c1fc083977e5b5f32bb036e5560062))
* simplify unauthorized message ([087383c](https://github.com/gravitee-io/gravitee-policy-jwt/commit/087383ce88e4c1fc810479b3506e7e7b849647f2))


### chore

* **deps:** update gravitee-parent ([7f93871](https://github.com/gravitee-io/gravitee-policy-jwt/commit/7f93871cd891085da1763eb12dd5f92b7673497e))


### BREAKING CHANGES

* **deps:** require Java17
* use apim version 4

# [4.0.0-alpha.4](https://github.com/gravitee-io/gravitee-policy-jwt/compare/4.0.0-alpha.3...4.0.0-alpha.4) (2023-07-07)


### Bug Fixes

* bump `gravitee-parent` to fix release on Maven Central ([e16c40a](https://github.com/gravitee-io/gravitee-policy-jwt/commit/e16c40a22ca97828c7803dfbda6dd2d0e2819f3c))

# [4.0.0-alpha.3](https://github.com/gravitee-io/gravitee-policy-jwt/compare/4.0.0-alpha.2...4.0.0-alpha.3) (2023-07-06)


### Bug Fixes

* properly handle token extraction ([702458b](https://github.com/gravitee-io/gravitee-policy-jwt/commit/702458bb45c1fc083977e5b5f32bb036e5560062))

# [4.0.0-alpha.2](https://github.com/gravitee-io/gravitee-policy-jwt/compare/4.0.0-alpha.1...4.0.0-alpha.2) (2023-07-05)


### Bug Fixes

* simplify unauthorized message ([087383c](https://github.com/gravitee-io/gravitee-policy-jwt/commit/087383ce88e4c1fc810479b3506e7e7b849647f2))

# [4.0.0-alpha.1](https://github.com/gravitee-io/gravitee-policy-jwt/compare/3.2.0...4.0.0-alpha.1) (2023-07-04)


### Bug Fixes

* bump dependencies versions ([0d3e4dd](https://github.com/gravitee-io/gravitee-policy-jwt/commit/0d3e4dd782cb13bb4b6f4c6b0f56d5ad9444a6b5))


### BREAKING CHANGES

* use apim version 4

# [3.2.0](https://github.com/gravitee-io/gravitee-policy-jwt/compare/3.1.1...3.2.0) (2023-05-29)


### Features

* provide execution phase in manifest ([92b15d9](https://github.com/gravitee-io/gravitee-policy-jwt/commit/92b15d97862e10dbbc43b421af34735fe2e86b8c))

## [3.1.1](https://github.com/gravitee-io/gravitee-policy-jwt/compare/3.1.0...3.1.1) (2023-04-18)


### Bug Fixes

* clean schema-form to make it compatible with gio-form-json-schema component ([dfd64f3](https://github.com/gravitee-io/gravitee-policy-jwt/commit/dfd64f358c5e71a47eb74414ba82885b9fcb33e3))

# [3.1.0](https://github.com/gravitee-io/gravitee-policy-jwt/compare/3.0.0...3.1.0) (2023-03-17)


### Bug Fixes

* bump version of gateway api ([d062a55](https://github.com/gravitee-io/gravitee-policy-jwt/commit/d062a557795f4e3b279351599e1c591a51d25b1b))
* **deps:** upgrade gravitee-bom & alpha version ([b2da107](https://github.com/gravitee-io/gravitee-policy-jwt/commit/b2da107c0998bd54be9294ff134e59f7cdd853db))


### Features

* rename 'jupiter' package in 'reactive' ([2af6540](https://github.com/gravitee-io/gravitee-policy-jwt/commit/2af6540ff562c27ea64670051ef4f667eef12d42))

# [3.1.0-alpha.1](https://github.com/gravitee-io/gravitee-policy-jwt/compare/3.0.1-alpha.1...3.1.0-alpha.1) (2023-03-13)


### Features

* rename 'jupiter' package in 'reactive' ([aaae6c5](https://github.com/gravitee-io/gravitee-policy-jwt/commit/aaae6c5802e4b1a652d630f398adcdd2c34f2b58))

## [3.0.1-alpha.1](https://github.com/gravitee-io/gravitee-policy-jwt/compare/3.0.0...3.0.1-alpha.1) (2023-02-02)


### Bug Fixes

* bump version of gateway api ([ae0bdad](https://github.com/gravitee-io/gravitee-policy-jwt/commit/ae0bdadaba7adc9c1469d7a2c2d48f64237ff170))

# [3.0.0](https://github.com/gravitee-io/gravitee-policy-jwt/compare/2.4.0...3.0.0) (2022-12-09)


### chore

* bump to rxJava3 ([a69c5b4](https://github.com/gravitee-io/gravitee-policy-jwt/commit/a69c5b47b3a0e846d27e00382b8989856755cfdc))


### BREAKING CHANGES

* rxJava3 required

# [3.0.0-alpha.1](https://github.com/gravitee-io/gravitee-policy-jwt/compare/2.4.0...3.0.0-alpha.1) (2022-10-19)


### chore

* bump to rxJava3 ([a69c5b4](https://github.com/gravitee-io/gravitee-policy-jwt/commit/a69c5b47b3a0e846d27e00382b8989856755cfdc))


### BREAKING CHANGES

* rxJava3 required

# [2.4.0](https://github.com/gravitee-io/gravitee-policy-jwt/compare/2.3.0...2.4.0) (2022-09-05)


### Bug Fixes

* plan selection for v3 engine ([82d4a49](https://github.com/gravitee-io/gravitee-policy-jwt/commit/82d4a49c89ba418d24e7b6a90ad4f641a204dcab))


### Features

* improve execution context structure ([1b5a166](https://github.com/gravitee-io/gravitee-policy-jwt/commit/1b5a166a252011ee1066ad61901c7c9d5938b586)), closes [gravitee-io/issues#8386](https://github.com/gravitee-io/issues/issues/8386)

# [2.3.0](https://github.com/gravitee-io/gravitee-policy-jwt/compare/2.2.0...2.3.0) (2022-08-16)


### Features

* migrate to the new version of Jupiter's SecurityPolicy ([b384ee8](https://github.com/gravitee-io/gravitee-policy-jwt/commit/b384ee8047ac25361a3df9ba23683905e301d96b))

# [2.3.0](https://github.com/gravitee-io/gravitee-policy-jwt/compare/2.2.0...2.3.0) (2022-08-16)


### Features

* migrate to the new version of Jupiter's SecurityPolicy ([b384ee8](https://github.com/gravitee-io/gravitee-policy-jwt/commit/b384ee8047ac25361a3df9ba23683905e301d96b))

# [2.2.0](https://github.com/gravitee-io/gravitee-policy-jwt/compare/2.1.1...2.2.0) (2022-08-08)


### Features

* **sme:** update security policy to be compatible with async reactor ([50f6426](https://github.com/gravitee-io/gravitee-policy-jwt/commit/50f64262a1e81eee3b8774e7a5069583ec87a7ee))

## [2.1.1](https://github.com/gravitee-io/gravitee-policy-jwt/compare/2.1.0...2.1.1) (2022-06-30)


### Bug Fixes

* **jupiter:** support plain text hmac key ([8ec1fa9](https://github.com/gravitee-io/gravitee-policy-jwt/commit/8ec1fa91f9919ba502532995a6f12afc4b46a9e6)), closes [gravitee-io/issues#7947](https://github.com/gravitee-io/issues/issues/7947)

# [2.1.0](https://github.com/gravitee-io/gravitee-policy-jwt/compare/2.0.0...2.1.0) (2022-06-10)


### Features

* **jupiter:** move to Jupiter SecurityPolicy ([24bbdac](https://github.com/gravitee-io/gravitee-policy-jwt/commit/24bbdacdc56d9063c3744d9858e2c2dff02c7397))

# [2.0.0](https://github.com/gravitee-io/gravitee-policy-jwt/compare/1.22.0...2.0.0) (2022-05-24)


### Code Refactoring

* use common vertx proxy options factory ([92d2da5](https://github.com/gravitee-io/gravitee-policy-jwt/commit/92d2da534641726ace500abc91db718941208461))


### BREAKING CHANGES

* this version requires APIM in version 3.18 and upper

# [1.22.0](https://github.com/gravitee-io/gravitee-policy-jwt/compare/1.21.0...1.22.0) (2022-01-21)


### Features

* **headers:** Internal rework and introduce HTTP Headers API ([28ea9c6](https://github.com/gravitee-io/gravitee-policy-jwt/commit/28ea9c600f08cf76d1aa0df463c418a66cbc4753)), closes [gravitee-io/issues#6772](https://github.com/gravitee-io/issues/issues/6772)
