// RightPass Android app (W2-05): the Credential Manager provider and the Autofill service.
//
// The Rust bridge comes from rightkit-android, which ships its Gradle library module inside the crate. Point
// `rightkit.android.dir` at that module's `android/` directory, from the pinned crate's source:
//
//   cargo metadata --format-version 1 --locked | <read "manifest_path" of package rightkit-android> -> <dir>/android
//
// or pass it on the command line: ./gradlew -Prightkit.android.dir=/path/to/rightkit-android/android :app:assembleDebug
// README.md has the exact commands. The directory is read-only input; nothing is written into it.

pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
    plugins {
        // Same pins as the rightkit-android 0.2.0 module's own settings. UNVERIFIED: confirm on the first real build.
        id("com.android.application") version "8.7.3"
        id("com.android.library") version "8.7.3"
        id("org.jetbrains.kotlin.android") version "2.0.21"
    }
}

dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "rightpass-android"
include(":app")

val rightkitAndroidDir = providers.gradleProperty("rightkit.android.dir").orNull
    ?: error(
        "Set -Prightkit.android.dir=<path to the rightkit-android crate's android/ directory>; see android/README.md.",
    )
include(":rightkit-android")
project(":rightkit-android").projectDir = file(rightkitAndroidDir)
