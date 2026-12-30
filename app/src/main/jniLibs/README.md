# Native libraries (jniLibs)

This directory holds the prebuilt native binaries bundled inside the APK. The
app loads them from the system-extracted native library dir, so it needs no
network at connect time.

## Required files

Place the binaries for each ABI. The sing-box binary is renamed to
`libsingbox.so`; the hev forwarder is `libhev-socks5-tunnel.so`.

### arm64-v8a
- `app/src/main/jniLibs/arm64-v8a/libsingbox.so`
  - Source: `sing-box-1.14.12-android-arm64.tar.gz` from
    https://github.com/SagerNet/sing-box/releases/tag/v1.14.12 — extract the
    `sing-box` ELF, rename to `libsingbox.so`.
- `app/src/main/jniLibs/arm64-v8a/libhev-socks5-tunnel.so`
  - Source: `libhev-socks5-tunnel.so` inside
    `hev-socks5-tunnel.aar` 2.21.0 from
    https://github.com/heiher/hev-socks5-tunnel/releases/tag/2.21.0
    (unzip the AAR, take `jni/arm64-v8a/libhev-socks5-tunnel.so`).

### x86_64 (emulator)
- `app/src/main/jniLibs/x86_64/libsingbox.so`
  - Source: `sing-box-1.14.12-android-amd64.tar.gz` — extract `sing-box`,
    rename to `libsingbox.so`.
- `app/src/main/jniLibs/x86_64/libhev-socks5-tunnel.so`
  - Source: `jni/x86_64/libhev-socks5-tunnel.so` from the AAR.

## Why bundled (not downloaded)

Running a binary straight from `filesDir` is denied on targetSdk 29+ (error=13),
and runtime downloads from the GitHub release CDN are frequently blocked. Bundling
the `.so`s in the APK removes both problems. `CoreLauncher.prepare()` launches
`File(applicationInfo.nativeLibraryDir, "libsingbox.so")`; `HevLoader` calls
`System.loadLibrary("hev-socks5-tunnel")`.

## Note

The binary assets themselves cannot be fetched from inside this build sandbox
(the release CDN host is unreachable). Add the files above locally to build a
fully functional APK.
