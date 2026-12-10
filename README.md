# Unbound Android Mods

Android packages for Unbound's existing NEI-Store interface, published by Linkzenic. The upstream catalog remains available; Unbound selects these Android builds for matching mod IDs.

## First mod: Turbo 1.1

Turbo is by **Skijer**, from [skijer/Shipwright](https://github.com/skijer/Shipwright/tree/f68ee4751341f0edb8d3e63eaee2df4a54dab2d0/mod-sdk/mods/turbo). Its C source and manifest are unchanged. `turbo-source.json` records the upstream revision and source hash verified against the original signed NEI-Store catalog.

The Android build was tested on an Odin 3 Portal with Unbound: L1 produced 8 gameplay updates per frame. Input, pause, menu registration, staging, restart and removal checks passed. This is not a claim that all other mods are Android compatible.

## Distribution

The `mods` release provides the signed `catalog.json` and `turbo.o2r`. Existing texture packs and bundled game compatibility packs are independent of this store. No ROMs or game assets are distributed here.

`public/android-mod-key.hex` is the public verification key. The private key is held separately as the repository's `ANDROID_MOD_SIGNING_KEY` Actions secret. The upstream publisher's key is neither used nor replaced.

## Release process

The Android mod store workflow is manually dispatched by `linkzenic` on `main`. It verifies the pinned source, reviewed Android candidate hash, ABI, 16 KiB segment alignment and native imports before signing. It emits an `android-store-release` artifact with package, catalog and actual CI provenance. Publication to the `mods` release follows review of that artifact using the `linkzenic` account. Package hashes are calculated after signing.

This first release packages the already built and hardware-tested candidate under `candidates/`. Automatic source-to-Android compilation is a follow-up; publishing a candidate does not rebuild it. Build provenance: Unbound base `608ebc7b89d985484d43fb2b344f9f072aaaeb16`, local Android preview SDK, NDK 26.0.10792818, arm64-v8a, minimum API 24. The runtime imports are compatible with preview APK31 and APK32.

The signing and binary-checking tools derive from the Unbound source at that base revision. The Android checker adds Android libraries/ABI/alignment checks and scans untyped undefined imports as well as function imports. Original mod authorship and publisher provenance are recorded separately.
