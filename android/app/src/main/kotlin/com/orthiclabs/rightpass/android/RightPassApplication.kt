package com.orthiclabs.rightpass.android

import android.app.Application
import android.util.Log
import com.orthiclabs.rightkit.android.RightKit

/**
 * Initialises the Rust bridge once per process, before any service or activity runs.
 *
 * `RightKit.init` (the rightkit-android module) loads the one native library, `librightpass_android_ffi.so`, and hands the
 * application Context and the app-private directories to Rust. The services below are started by the system with no main
 * app alive, so this is the only place that can guarantee the library is ready on a cold start.
 *
 * A failed init is logged by code and the process carries on: every [NativeVault] call then answers `not_initialised` (or
 * fails to link) and the services refuse, which is the safe outcome.
 */
class RightPassApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        try {
            RightKit.init(this, debugLogging = BuildConfig.DEBUG, libraryName = NativeVault.LIBRARY)
        } catch (e: RightKit.InitException) {
            Log.e(TAG, "native bridge init failed, code ${e.code}")
        } catch (e: UnsatisfiedLinkError) {
            Log.e(TAG, "native library missing: run the cargo-ndk build (android/README.md)")
        }
    }

    private companion object {
        const val TAG = "RightPass"
    }
}
