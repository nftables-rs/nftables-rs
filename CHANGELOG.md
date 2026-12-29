# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

## [0.7.0](https://github.com/nftables-rs/nftables-rs/compare/v0.6.3...v0.7.0)

Greetings from the 40C3 in Hamburg! It's great to see a Pixelflut wall running
on nftables-rs. Thanks to everyone who reported bugs, sent patches and
reviewed for this release.

### ⚠️ Read before upgrading

**`Operator::LT` and `Operator::GT` were swapped in 0.6.x and earlier.** A rule
built with `Operator::LT` was applied as `>`, and the other way round (#248).
Both operators now use the symbols from libnftables-json(5): `LT` is `<` and
`GT` is `>`. This was checked against real `nft -j` output (nftables 1.1.3):
a rule built with `Operator::LT` now lists as `tcp dport < 1024`.

This silently changes behavior. The code still compiles and raises no error.
If you worked around the old bug by using `GT` where you meant "less than"
(or the reverse), **remove the workaround when you upgrade**, or your rules
will do the opposite of what you intend. Review every use of `Operator::LT`
and `Operator::GT`, including rules you read back from `nft`.
`LEQ`, `GEQ`, `EQ`, `NEQ` and `IN` are unchanged.

Other things to check when upgrading:

- The minimum supported Rust version is now **1.85** (was 1.76).
- `CTTimeout` models the timeout policy as a multi-state map (for example
  `{"replied": 86400, "unreplied": 480}`) instead of a single state/value
  pair (#247). The `NfListObject` variant is now named `ct timeout` in JSON.
- `set` statements are modeled as statements, not expressions, and `Set` has
  the new fields `stmt` and `auto_merge` (#258).

### ⛰️ Features

- *(schema)* Support for set counter and auto-merge - ([0458873](https://github.com/nftables-rs/nftables-rs/commit/04588737316acbca3426c96018e64ea086db6baf))

### 🐛 Bug Fixes

- *(expr)* Serialize verdicts as objects - ([5e51d14](https://github.com/nftables-rs/nftables-rs/commit/5e51d14621a457091491e293bdcb0d687267e77d))
- *(schema)* Model set stmt as statements, not expressions - ([b04b64b](https://github.com/nftables-rs/nftables-rs/commit/b04b64b0f55d63d7d3ac9bc207d34b41027bd8b4))
- *(schema)* Allow deserializing rules without expr - ([b19cea6](https://github.com/nftables-rs/nftables-rs/commit/b19cea6c928593d2e943fa12379d228caadf2fc0))
- *(schema)* Support deserialization of verdict maps - ([34e3672](https://github.com/nftables-rs/nftables-rs/commit/34e367232179cd677db82a691e1703e643ccf0db))
- *(schema)* Replace CTTimeout scalar state/value with multi-state policy map - ([dacf476](https://github.com/nftables-rs/nftables-rs/commit/dacf476d98d90eea05b39e160cdd83359f04edb7))
- *(stmt)* Change LT and GT operators to match spec - ([d6cd558](https://github.com/nftables-rs/nftables-rs/commit/d6cd5582c673b2b529feaec6635a17e1146d26cb))

### 📚 Documentation

- *(schema)* Document SetType::Verdict - ([b33a031](https://github.com/nftables-rs/nftables-rs/commit/b33a031b356d8061b86ff36d272a8eac3f549426))

### 🧪 Testing

- *(expr)* Cover verdict serialization - ([d6780b3](https://github.com/nftables-rs/nftables-rs/commit/d6780b3125e0c06169700122bc85c98977f31f04))
- *(schema)* Cover set stmt and auto-merge - ([ae9e63d](https://github.com/nftables-rs/nftables-rs/commit/ae9e63d3da2440d89ba3c80d0776e2a8b6e905de))
- *(schema)* Cover verdict maps - ([4819969](https://github.com/nftables-rs/nftables-rs/commit/4819969920b48a2a8497b50494a87ef8d22bbff6))
- *(schema)* Add ct timeout fixture and check serialized json - ([229e105](https://github.com/nftables-rs/nftables-rs/commit/229e1050dcdb94041bd8b6ddc62fd5bc5ea27c02))
- *(stmt)* Cover match operator symbols - ([9d2b3b4](https://github.com/nftables-rs/nftables-rs/commit/9d2b3b46baae047b7327cd16ea7a8dd96a581658))

### 📦 Dependencies

- Bump `async-process` 2.4.0 → 2.5.0, `bytes` 1.11.0 → 1.11.1, `schemars` 1.2.0 → 1.2.1, `serde` 1.0.219 → 1.0.225, `serde_json` 1.0.142 → 1.0.145, `serde_path_to_error` 0.1.17 → 0.1.20, `serial_test` 3.2.0 → 3.3.1, `tempfile` 3.20.0 → 3.22.0, `thiserror` 2.0.14 → 2.0.16
- *(deps)* Bump the cargo group across 1 directory with 4 updates - ([8f4ce5c](https://github.com/nftables-rs/nftables-rs/commit/8f4ce5c2fb7b77d4253cca76818eba693c911cfa))
- *(deps)* Update all dependencies and raise MSRV to 1.85 - ([6d31221](https://github.com/nftables-rs/nftables-rs/commit/6d312218ebbcc63d469e05049b7aea44ae683f80))
- *(deps)* Bump schemars, serde_json, tokio and tempfile - ([309e840](https://github.com/nftables-rs/nftables-rs/commit/309e840a2e5ceecfb0fa451bfd4062ff10ef6955))
- *(deps)* Bump serde, thiserror, tokio, datatest-stable and tempfile - ([1fd0448](https://github.com/nftables-rs/nftables-rs/commit/1fd0448994b5d89d778b7434609e007bb697cdaa))


## [0.6.3](https://github.com/nftables-rs/nftables-rs/compare/v0.6.2...v0.6.3)

### 🐛 Bug Fixes

- Bitwise flags or with more than two operands - ([9024a91](https://github.com/nftables-rs/nftables-rs/commit/9024a91fc4d8764bc70c66eee8ce54ca599bfc9e))
  - Changed BinaryOperation::OR to accept Vec<Expression> instead of exactly two.
  - Added regression test (tests/test_bit_flags)
- Accept single or multiple set/map flags - ([54ba9a3](https://github.com/nftables-rs/nftables-rs/commit/54ba9a30e9d083be64dbf2b777fed56ffe173236))
- Accept single or multiple synproxy flags - ([c7ce1b0](https://github.com/nftables-rs/nftables-rs/commit/c7ce1b0c4a3a26bf3b8e86fffd5b4519a518bad9))
- Accept fib flags as string or array - ([d234af6](https://github.com/nftables-rs/nftables-rs/commit/d234af6ea17015dfd62cc249c38b15565fbfa3dd))
- Correctly parse log opts as array - ([0294fb2](https://github.com/nftables-rs/nftables-rs/commit/0294fb260173669ed556ba007642c875a6c3d71e))
- Do not panic when parsing an unsupported log flag - ([4c6a943](https://github.com/nftables-rs/nftables-rs/commit/4c6a943fef48457ca55f4b62ab944e58ad61607f))

### 🧪 Testing

- *(expr)* Bitwise flags or with more than two operands - ([f1d6e16](https://github.com/nftables-rs/nftables-rs/commit/f1d6e16bd6d91d6185cdf501be36401c58dfefaa))


## [0.6.2](https://github.com/nftables-rs/nftables-rs/compare/v0.6.1...v0.6.2)

### 🐛 Bug Fixes

- Clippy string format lint - ([39b5796](https://github.com/nftables-rs/nftables-rs/commit/39b57961da47dd7dedb520b42f3a136e4d4ad1c9))

### 📚 Documentation

- *(expr)* Fix Payload docs - ([11f9657](https://github.com/nftables-rs/nftables-rs/commit/11f9657f42308c238fbbf76319c0956d24936b9c))


## [0.6.1](https://github.com/nftables-rs/nftables-rs/compare/v0.6.0...v0.6.1)

This release adds the command `./nftables-rs schema <export-path>` to export a
*JSON Schema* of our implementation of the nftables JSON API.

### ⛰️ Features

- *(cli)* Add json schema export using schemars - ([79fe2f8](https://github.com/nftables-rs/nftables-rs/commit/79fe2f81ad3ab4d48de5784289914707e608a4af))

### 📚 Documentation

- Update license-mit copyright owner - ([d90ddb9](https://github.com/nftables-rs/nftables-rs/commit/d90ddb9edb3f38ee30dbea050d55db3dff5b6a79))
- Update new github org URL - ([95f1f68](https://github.com/nftables-rs/nftables-rs/commit/95f1f68ae246d87ed74872314ef08c931c68ce61))

Thanks to @joelMuehlena for adding the JSON Schema export.


## [0.6.0](https://github.com/nftables-rs/nftables-rs/compare/v0.5.0...v0.6.0)

This release includes memory optimizations, adds async helpers (optionally via tokio) and improves expressions documentation.

### ⛰️ Features

- *(expr)* [**breaking**] Add documentation, default impls for expressions,
  add attributes to socket expression - ([13c0849](https://github.com/nftables-rs/nftables-rs/commit/13c084968b04bba73a8161f8947f9d4901580a93))
- *(expr)* [**breaking**] Make range fixed-sized array, not slice - ([1ce8021](https://github.com/nftables-rs/nftables-rs/commit/1ce80215bdf4d6ce0d42794127caa11d4b270626))
- *(helper)* Add async helpers - ([81cd4f3](https://github.com/nftables-rs/nftables-rs/commit/81cd4f37387519eb7bfba833e9be13ed5ed728f6))
- *(helper)* Generalize helper arguments - ([021668a](https://github.com/nftables-rs/nftables-rs/commit/021668a9231864d597b9165719df9830ca8b0c92))
- *(helper)* [**breaking**] Make helper APIs accept borrowed values - ([091adb4](https://github.com/nftables-rs/nftables-rs/commit/091adb43134f523c4ae7276d59f87e55e3436d93))
- [**breaking**] Replace Cow<'static, _> with 'a - ([c22a2a4](https://github.com/nftables-rs/nftables-rs/commit/c22a2a47d68888441028e4921711b72ac15aee2a))
- [**breaking**] Reduce stack usage by selectively wrapping large values in Box - ([583b2d5](https://github.com/nftables-rs/nftables-rs/commit/583b2d58cb3a8d55a348752b7ef248a00df899bf))
- [**breaking**] Use `Cow` whenever possible instead of owned values - ([8ddb5ff](https://github.com/nftables-rs/nftables-rs/commit/8ddb5ff132e757b95ac8b4cb8e05295f38a7098e))

### 🐛 Bug Fixes

- *(expr)* [**breaking**] Revert recursive Cow<[Expression]> back to Vec - ([75b7f48](https://github.com/nftables-rs/nftables-rs/commit/75b7f48795fe87857f2e9dfcd859eb5075de30ac))
- *(stmt)* Allow port-range for nat port - ([07d062a](https://github.com/nftables-rs/nftables-rs/commit/07d062a8de0827a8a50f865d9ceaf61975ad8415))
- *(stmt)* [**breaking**] Match anonymous and named quotas - ([61ba8ea](https://github.com/nftables-rs/nftables-rs/commit/61ba8eaec6502674104b77666dc89f8bc052e7ad))
- *(tests)* Fix datatest_stable::harness macro usage - ([3948819](https://github.com/nftables-rs/nftables-rs/commit/3948819e109e4fe66ed1f7a954c9bd6d2f6530e6))

### 📚 Documentation

- *(helper)* Add docs for async helpers - ([3a6be32](https://github.com/nftables-rs/nftables-rs/commit/3a6be325a8f97bc42ca15cc4c4e183aa369c80ac))
- *(readme)* Fix call to apply_ruleset() - ([210e4ee](https://github.com/nftables-rs/nftables-rs/commit/210e4ee7c3eafd265be7e997294ba68571732ecc))
- *(readme)* Update examples - ([4857791](https://github.com/nftables-rs/nftables-rs/commit/48577917d67703819a9b73f3866df0bfaa3773eb))
- Define msrv - ([dfc8517](https://github.com/nftables-rs/nftables-rs/commit/dfc8517372dd8360dac27fbf8859d32b2f8f8bad))

### 🧪 Testing

- *(deserialize)* Generate deserialize tests with harness - ([68332fd](https://github.com/nftables-rs/nftables-rs/commit/68332fd8dfe3d03921b8f0fad64a324ba4b6b326))
- *(stmt)* Extend nat test with port range - ([ad0b46a](https://github.com/nftables-rs/nftables-rs/commit/ad0b46a0f5b6a739e10e0d8b2a39b50547ab02f3))

### ⚙️ Miscellaneous Tasks

- *(msrv)* [**breaking**] Increase msrv to 1.76 - ([76e7e7a](https://github.com/nftables-rs/nftables-rs/commit/76e7e7ad6b277bb63dd632adfe022cccf9959c5c))


## [0.5.0](https://github.com/namib-project/nftables-rs/compare/v0.4.1...v0.5.0)

This release completes documentation for `schema` and adds support for **tproxy**,
**synproxy** and **flow**/**flowtable** statements/objects.

### ⚠️ Breaking Changes

- Enum `stmt::Statement`:
  - adds variants `Flow`, `SynProxy` and `TProxy`,
  - removes variant `CounterRef`,
  - receives a `#[non_exhaustive]` mark.
- Struct `stmt::Counter` became enum.
- Enum `schema::NfListObject` adds variant `SynProxy`.
- Removed functions `schema::Table::new()`, `schema::Table::new()` and `schema::Rule::new()`.

### ⛰️ Features

- *(schema)* [**breaking**] Add default impl, add doc comments - ([abd3156](https://github.com/namib-project/nftables-rs/commit/abd3156e846c13be3a9c8a9df31395580ba0d75b))
- *(schema)* Qualify limit's per-attribute as time unit enum - ([42c399d](https://github.com/namib-project/nftables-rs/commit/42c399d2d26e8cb4ae9324e5315bcb746beb6f10))
- *(stmt)* Implement flow statement - ([a3209cb](https://github.com/namib-project/nftables-rs/commit/a3209cb2c293f64043d96a454dee9970eeda679a))
- Add synproxy statement and list object - ([0108fbf](https://github.com/namib-project/nftables-rs/commit/0108fbfc9ecf6523083b4bd77215431a90e11c16))

### 🐛 Bug Fixes

- *(stmt)* [**breaking**] Fix named counter - ([9f109c5](https://github.com/namib-project/nftables-rs/commit/9f109c51e4b657acf1194e4342f175b0394d2cd8))
- Add doc comment and trait derive to counters - ([617b071](https://github.com/namib-project/nftables-rs/commit/617b071330960cc8092ded5fcbaf91c0579e35d1))
- [**breaking**] Store NfListObjects in heap - ([51ccf10](https://github.com/namib-project/nftables-rs/commit/51ccf106dac1b810eec6d61af602284d594c440a))

### 📚 Documentation

- *(lib)* Add library description - ([2e98483](https://github.com/namib-project/nftables-rs/commit/2e98483b74a75c0e3dfed9dc53cc8d87ee0edda4))
- *(readme)* Add @JKRhb as maintainer - ([021abc1](https://github.com/namib-project/nftables-rs/commit/021abc1cbf636f980084e8390924691fa873d3df))
- *(visitor)* Fix doc comment syntax - ([d8e0c68](https://github.com/namib-project/nftables-rs/commit/d8e0c68391fdaa07c66ebb53e202239fae53be4b))
- Fix long doc comments in expr, stmt - ([290c5bb](https://github.com/namib-project/nftables-rs/commit/290c5bbb0c3890c0fa94b915e27b1d26b48f5042))
- Add doc comments for tproxy - ([e13a5ed](https://github.com/namib-project/nftables-rs/commit/e13a5ed90d9dcc9475e66e64ad0dc29a7bc71514))

### 🧪 Testing

- *(schema)* Add set and map nft/json test - ([03db827](https://github.com/namib-project/nftables-rs/commit/03db827a9a8630a3f10129b91eb47b06cb667c36))
- *(stmt)* Add serialization test for flow, flowtable - ([fd88573](https://github.com/namib-project/nftables-rs/commit/fd8857314d8a611724d753567664fd9301d4299e))
- Refactor nftables-json test script with unshare - ([3799022](https://github.com/namib-project/nftables-rs/commit/3799022069311f47770aa061da5c05bf70e306bb))
- Add test for synproxy - ([910315b](https://github.com/namib-project/nftables-rs/commit/910315ba22a8fc2f38e3d0e2ac84c670deb2ec82))
- Re-convert json data from nftables files - ([1ca5421](https://github.com/namib-project/nftables-rs/commit/1ca5421807e4663087cdcf5801ead27b74eb6b72))


## [0.4.1] - 2024-05-27

### ⚙️ Miscellaneous Tasks

- Add dependabot, git-cliff, release-plz
- Add github issue templates
- Add rust fmt check for pull requests
- Consolidate rust-fmt into rust workflow
- *(dep)* Bump dependencies serde, serde_json, serial_test

### Build

- Add devcontainer configuration

<!-- generated by git-cliff -->
