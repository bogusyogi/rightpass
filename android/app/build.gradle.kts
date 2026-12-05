// The RightPass Android app module (W2-05): CredentialProviderService, AutofillService and the activities they launch.
//
// Native input (git-ignored, produced by cargo-ndk, see ../README.md):
//   src/main/jniLibs/<abi>/librightpass_android_ffi.so
//
// Every version below resolves (gradle.lockfile, Gradle 8.11.1, 2026-12-05); nothing has been compiled or run on a device yet.
// `androidx.credentials:credentials` carries the `androidx.credentials.provider` package used here; 1.5.0 is the line the
// API names in the Kotlin sources were checked against (each source file marks the names it is least sure of).

import groovy.json.JsonSlurper

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.orthiclabs.rightpass.android"
    compileSdk = 35
    // Mirrors the rightkit-android pin (its src/abi.rs and scripts/toolchain.versions).
    ndkVersion = "27.2.12479018"

    defaultConfig {
        applicationId = "com.orthiclabs.rightpass"
        // minSdk 28 is the floor of the rightkit-android module (a RightKit choice). Credential Manager needs Android 14
        // (API 34); the Autofill service covers 28 to 33 and the apps that have not adopted Credential Manager.
        minSdk = 28
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    buildFeatures {
        buildConfig = true
    }

    sourceSets {
        getByName("main") {
            jniLibs.srcDir("src/main/jniLibs")
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            // Signing: supplied by the release pipeline (W5-02), never committed. See ../README.md, "Signing".
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    lint {
        // Release builds fail on lint errors; nothing is waived here.
        abortOnError = true
    }
}

kotlin {
    jvmToolchain(17)
}

// Every configuration locks its resolved dependencies (gradle.lockfile beside this file; regenerate with
// `gradle :app:dependencies --write-locks`, see ../README.md).
dependencyLocking {
    lockAllConfigurations()
}

dependencies {
    // The Rust bridge: JavaVM and Context capture, app paths, Keystore bridge. Included from the pinned crate's android/.
    implementation(project(":rightkit-android"))
    // CredentialProviderService, PendingIntentHandler, the entries, CallingAppInfo, GetCredentialResponse and friends.
    implementation("androidx.credentials:credentials:1.5.0")
    // BiometricPrompt and CryptoObject.
    implementation("androidx.biometric:biometric:1.1.0")
    // FragmentActivity for BiometricPrompt, and AlertDialog for the account chooser.
    implementation("androidx.appcompat:appcompat:1.7.0")
}

// Gate A6 (docs/pack-v2/08_Deterministic_Gates.md): the manifest declares no accessibility service for fill.
val verifyNoAccessibilityService by tasks.registering {
    val manifest = layout.projectDirectory.file("src/main/AndroidManifest.xml")
    doLast {
        val text = manifest.asFile.readText()
        check(!text.contains("BIND_ACCESSIBILITY_SERVICE") && !text.contains("android.accessibilityservice")) {
            "The manifest declares an accessibility service; RightPass does not fill through accessibility (gate A6)."
        }
    }
}

// A release must not ship the placeholder allowlist: with no privileged browser listed, Chrome and Samsung Internet are
// treated as ordinary apps and refused. Fetch the published list first (../README.md, "Privileged-browser allowlist").
val verifyPrivilegedAllowlist by tasks.registering {
    val allowlist = layout.projectDirectory.file("src/main/assets/privileged_browsers.json")
    doLast {
        val parsed = JsonSlurper().parseText(allowlist.asFile.readText()) as? Map<*, *>
        val apps = parsed?.get("apps") as? List<*>
        check(apps != null && apps.isNotEmpty()) {
            "assets/privileged_browsers.json is still the placeholder (no apps). Fetch the published allowlist before a release build."
        }
    }
}

tasks.configureEach {
    if (name == "preBuild") dependsOn(verifyNoAccessibilityService)
    if (name == "preReleaseBuild") dependsOn(verifyPrivilegedAllowlist)
}
