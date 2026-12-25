# Unbound Android Mods

Android builds of the mods published in [Unbound's NEI-Store](https://github.com/skijer/Shipwright), maintained by Linkzenic. Mod authors retain their authorship. They do not need Android Studio, an Android SDK, repository variables, signing keys or an Android-specific release process.

## Automatic updates

The **Android mod store** workflow checks the signed upstream catalog every six hours. It can also be started manually. A changed mod source, Android host SDK or trusted build tool triggers a rebuild. Already-published matching builds are skipped.

1. Verify the upstream catalog using its pinned public signing key.
2. Select the SDK matching the newest app release from this repository's developer downloads, verify its checksum, archive, host library and exact source commit. Older SDK attachments remain supported for compatibility.
3. Retrieve the mod's exact published Git revision and directory. Its complete source hash must match the signed upstream catalog.
4. Scan the sources and compile with our trusted declarative build project, NDK 26, ARM64/API 24 and 16 KiB page alignment. Submitted build scripts never execute. Source scanning, preprocessor checks, cppcheck, Semgrep, link resolution and binary/import checks must pass.
5. In a separate job, independently verify the upstream input, original package signature, expected manifest/assets, Android binary and publishing destination. Sign with **our** existing Android key, upload immutable packages, and update the signed catalog last.

The upstream maintainer does not download an SDK or change settings for this process. A mod requiring porting appears in our workflow report; its failed candidate is never published. Other successful mods can be published. An existing working Android version is retained until its replacement passes. Delisted/removed upstream mods are hidden, and mods missing required Android companions are hidden until those companions are available.

**Banjo Mask** uses a local [partial-load patch](tools/banjo_mask/partial-load.patch) for upstream revision `e3f9934`. After verifying the signed source tree, the builder patches only the staged copy and checks the resulting file hash before running a native retry test. The test simulates each model failing and the bone allocation failing, then checks recovery and reuse. A changed revision or source hash holds Banjo for review and keeps the last working package available. Check whether upstream has fixed the loader before updating the pins or retiring the patch.

**Wolf Link** uses an [audio bank patch](tools/wolf_link/audio-load.patch) for upstream revision `279f6a8`. The mixer stays silent until the entire bank is ready. A failed load frees the partial bank. The build checks the upstream and patched trees before running the [ROM-free regression](tools/wolf_link/audio.c) on the staged loader and mixer entry. Review any source revision change before rebuilding.

Compilation and static/binary checks are automated. They do not prove gameplay correctness. Android-specific compatibility fixes and gameplay testing remain our responsibility.

## Downloads and trust

The existing [`mods` release](https://github.com/linkzenic/Unbound-Android-Mods/releases/tag/mods) holds the signed `catalog.json` and packages used by our Android port. Package filenames include their build fingerprint and workflow run, so interrupted uploads cannot overwrite a working download. The catalog is uploaded only after every newly referenced package has been uploaded and verified. Historical package assets are retained so clients holding an older catalog keep working.

`public/android-mod-key.hex` is our Android verification key; its private counterpart exists only in the repository's `ANDROID_MOD_SIGNING_KEY` Actions secret. `public/upstream-mod-key.hex` authenticates the original catalog/packages. Upstream's private key is neither needed nor replaced. A key rotation requires an explicit trusted-key update.

Only `main` in `linkzenic/Unbound-Android-Mods`, running under `linkzenic` or the scheduled Actions identity, can publish. Build jobs have read-only tokens and no signing secret. The publisher executes only committed trusted tooling, never submitted source or scripts. Its token can update this repository's existing `mods` release; the workflow does not create releases or alter release notes.

## Android mod SDK

Players do not need this download. Unbound installs mods through NEI Store; our automation uses the SDK when compiling their Android versions.

Developers working on the Android port can download the host library matching **Unbound v0.13.14-beta.7**:

- [Android ARM64 mod SDK](https://github.com/linkzenic/Unbound-Android-Mods/releases/download/mods/Unbound-v0.13.14-beta.7-Android-ModSdk.zip)
- [SDK SHA-256 checksum](https://github.com/linkzenic/Unbound-Android-Mods/releases/download/mods/Unbound-v0.13.14-beta.7-Android-ModSdk.zip.sha256)

These are permanent developer downloads, separate from the player-facing app releases. Each SDK identifies its exact app source commit. The corresponding app is available from [Unbound releases](https://github.com/linkzenic/Unbound-Ports/releases).

## Maintenance

- Workflow summaries and `android-publish-report` identify successful updates and mods needing attention. Per-mod compiler/analyzer logs are in the `android-build-*` artifacts. These diagnostics may expire; published SDKs, catalogs and packages are release assets and do not expire with Actions artifacts.
- Failed mods retry at the next scheduled check. **Rebuild unchanged mods** forces a complete rebuild.
- A missing SDK, invalid signature, checksum mismatch, upstream catalog rollback or unexpected publishing destination stops publication. A missing catalog is never treated as an empty store.
- Trusted SDK tooling is vendored under `sdk/`; `sdk/PROVENANCE.json` identifies its source revision. Changes to tooling automatically invalidate existing build fingerprints.
- Tests: `python -m pip install -r requirements.txt` then `python -m unittest discover -s tests -v`.

The initial Turbo build was tested on an Odin 3 Portal. This is not a claim that every automatically compiled mod has been tested in-game. Original source provenance for that pilot is retained in `turbo-source.json`.

## Testing an app update before release

The app repository's **Mobile builds** workflow can validate an unreleased APK/SDK by setting **sdk_validation_run** to a successful app build run ID. Its read-only jobs check out this repository's pinned build tooling, verify the APK/SDK checksums and exact matching host, and compile the catalog without signing or publishing. This runs where the app artifact lives, so no cross-repository artifact token or extra secret is needed. The publisher independently refuses unreleased candidate SDKs. After an approved app/SDK release, normal catalog polling consumes the versioned release asset and publishes passing mods.

Our Android SDK tooling supplies the API-24 C11 clock compatibility needed by portable mods. It also preserves the sole legacy `modapi: 2` metadata addition when it matches the authenticated original package; every other manifest difference remains an error.
