plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}
val vCode = (System.getenv("GITHUB_RUN_NUMBER") ?: "1").toInt()

android {
    namespace = "com.vpnstar.app"
    compileSdk = 34
    defaultConfig {
        applicationId = "com.vpnstar.app"
        minSdk = 21          // Android 5.0+
        targetSdk = 34
        versionCode = vCode
        versionName = "1.0.$vCode"
    }
    // One fixed signing key for every build, so a new APK can be installed over the old one.
    signingConfigs {
        create("star") {
            storeFile = file("vpnstar.jks")
            storePassword = "mLlyhMYXjA50__h2OWznJ-V-"
            keyAlias = "vpnstar"
            keyPassword = "mLlyhMYXjA50__h2OWznJ-V-"
        }
    }
    buildTypes {
        debug { signingConfig = signingConfigs.getByName("star") }
        release { isMinifyEnabled = false; signingConfig = signingConfigs.getByName("star") }
    }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    kotlinOptions { jvmTarget = "17" }
    buildFeatures { compose = true }
}
dependencies {
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.activity:activity-compose:1.9.2")
    implementation(platform("androidx.compose:compose-bom:2024.09.00"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui")
}
