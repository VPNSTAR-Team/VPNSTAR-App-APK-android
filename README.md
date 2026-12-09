# VPN STAR

## Build the APK
1. Open this folder in Android Studio (Koala or newer); it creates the Gradle wrapper and syncs.
2. Build > Build APK(s) -> app/build/outputs/apk/debug/app-debug.apk

## Status
- UI (FA/EN), settings, log screen, logo: done
- L2TP/IPsec (IKEv1 PSK + NAT-T + ESP transport + L2TP + PPP/MS-CHAPv2): implemented in
  app/src/main/java/com/vpnstar/app/net (pure Java). Tested end-to-end only against a mock server
  (tools/MockTest.java), NOT yet against a real MikroTik.
- SSTP: implemented (src/main/java/com/vpnstar/app/net/SstpEngine.java, tested with tools/MockSstpTest.java). PPTP: not implemented.

## Run the protocol self-test on a PC (needs JDK 17+)
    javac -d out app/src/main/java/com/vpnstar/app/net/*.java tools/MockTest.java
    java -cp out com.vpnstar.app.net.MockTest

## Build the APK without Android Studio (GitHub Actions)
1. Create a free GitHub repository and upload the contents of this folder (keep the `.github` folder).
2. Open the repository's "Actions" tab > "Build APK" > "Run workflow".
3. When it finishes, download the artifact "VPN-STAR-apk" -> app-debug.apk, then install it on the phone
   (allow "Install unknown apps").

## Notes
- All builds are signed with one fixed key (app/vpnstar.jks), so a newer APK installs over an older one.
  Keep the repository PRIVATE and never replace this file (a different key forces users to uninstall first).
- Version name is 1.0.2; the versionCode follows the GitHub run number so every build is newer than the previous one.
- The in-app updater was removed for now; it can be added later.
