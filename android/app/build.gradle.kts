plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("com.google.gms.google-services")
}

android {
    namespace = "com.fraudshield.app"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.fraudshield.app"
        minSdk = 26
        targetSdk = 34
        versionCode = 1
        versionName = "0.1-phase1"
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        viewBinding = true
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.activity:activity-ktx:1.9.1")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.constraintlayout:constraintlayout:2.1.4")
    implementation("androidx.recyclerview:recyclerview:1.3.2")

    // Networking
    implementation("com.squareup.okhttp3:okhttp:4.12.0")

    // Coroutines for async network calls
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")

    // Lifecycle scope
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.4")

    // EncryptedSharedPreferences — used by ScanHistory and ClassificationCache
    // to encrypt sensitive data (message snippets, scan results) at rest.
    implementation("androidx.security:security-crypto:1.1.0-alpha06")

    // Google Sign-In — used to obtain an OAuth token for Gmail API access
    implementation("com.google.android.gms:play-services-auth:21.2.0")

    // WorkManager — periodic background Gmail polling (fires every ~15 min)
    implementation("androidx.work:work-runtime-ktx:2.9.1")

    // Gson — parses Gmail REST API JSON responses
    implementation("com.google.code.gson:gson:2.11.0")
}
