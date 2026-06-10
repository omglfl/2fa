import java.util.Properties

plugins {
    alias(libs.plugins.android.library)
}

android {
    namespace = "com.liaofl.twofa.core.rust"

    compileSdk {
        version = release(36) {
            minorApiLevel = 1
        }
    }

    defaultConfig {
        minSdk = 29
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlin {
        jvmToolchain(17)
    }

    sourceSets {
        getByName("main") {
            jniLibs.srcDir(layout.buildDirectory.dir("generated/rustJniLibs").get().asFile)
        }
    }
}

dependencies {
    implementation(project(":core:totp"))
    implementation(libs.jna)
}

val rustWorkspaceDir = rootProject.file("../../core/rust")
val rustJniLibsDir = layout.buildDirectory.dir("generated/rustJniLibs")
val localProperties = Properties().apply {
    val file = rootProject.file("local.properties")
    if (file.exists()) {
        file.inputStream().use(::load)
    }
}
val androidSdkDir = localProperties.getProperty("sdk.dir")
    ?: System.getenv("ANDROID_HOME")
    ?: System.getenv("ANDROID_SDK_ROOT")
val androidNdkDir = androidSdkDir
    ?.let(::file)
    ?.resolve("ndk")
    ?.listFiles()
    ?.filter { it.isDirectory }
    ?.maxByOrNull { it.name }

val buildRustCoreAndroidNative by tasks.registering(Exec::class) {
    group = "rust"
    description = "Build twofa-core native libraries for Android ABIs."
    workingDir = rustWorkspaceDir
    executable = "cargo"
    args(
        "ndk",
        "-t",
        "arm64-v8a",
        "-t",
        "armeabi-v7a",
        "-t",
        "x86_64",
        "-o",
        rustJniLibsDir.get().asFile.absolutePath,
        "build",
        "-p",
        "twofa-core",
        "--release",
    )
    androidNdkDir?.let { ndkDir ->
        environment("ANDROID_NDK_HOME", ndkDir.absolutePath)
        environment("ANDROID_NDK_ROOT", ndkDir.absolutePath)
    }
    inputs.file(rustWorkspaceDir.resolve("Cargo.toml"))
    inputs.file(rustWorkspaceDir.resolve("Cargo.lock"))
    inputs.dir(rustWorkspaceDir.resolve("crates/twofa-core/src"))
    outputs.dir(rustJniLibsDir)
}

tasks.matching { it.name == "preBuild" }.configureEach {
    dependsOn(buildRustCoreAndroidNative)
}
