plugins {
    id("com.android.application")
}

val releaseKeystorePath = System.getenv("CAR_KEY_KEYSTORE_PATH")

android {
    namespace = "dev.logiclabs.remotekey"
    compileSdk = 36

    defaultConfig {
        applicationId = "dev.logiclabs.remotekey"
        minSdk = 24
        targetSdk = 36
        versionCode = 57
        versionName = "3.5.0"
        manifestPlaceholders["appLabel"] = "Remote Key"
    }

    buildFeatures {
        buildConfig = true
    }

    testOptions.unitTests.isIncludeAndroidResources = true

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    signingConfigs {
        create("release") {
            storeFile = file(releaseKeystorePath ?: "missing-release-keystore.jks")
            storePassword = System.getenv("CAR_KEY_STORE_PASSWORD")
            keyAlias = System.getenv("CAR_KEY_KEY_ALIAS")
            keyPassword = System.getenv("CAR_KEY_KEY_PASSWORD")
        }
    }

    buildTypes {
        debug {
            applicationIdSuffix = ".test"
            versionNameSuffix = "-test"
            manifestPlaceholders["appLabel"] = "Remote Key"
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"))
            signingConfig = signingConfigs.getByName("release")
        }
    }
}

tasks.withType<org.gradle.api.tasks.testing.Test>().configureEach {
    systemProperty("blekey.layoutReportsDir", layout.buildDirectory.dir("reports/scaling").get().asFile.absolutePath)
}

dependencies {
    implementation("com.journeyapps:zxing-android-embedded:4.3.0") { isTransitive = false }
    implementation("com.google.zxing:core:3.5.3")
    implementation("androidx.activity:activity:1.12.4")
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("androidx.fragment:fragment:1.8.9")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
    testImplementation("org.robolectric:robolectric:4.16.1")
}
