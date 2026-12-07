# VPN STAR

## Build the APK
1. Open this folder in Android Studio (Koala or newer); it creates the Gradle wrapper and syncs.
2. Build > Build APK(s) -> app/build/outputs/apk/debug/app-debug.apk

## Status
- UI (FA/EN), settings, log screen, logo: done
- L2TP/IPsec (IKEv1 PSK + NAT-T + ESP transport + L2TP + PPP/MS-CHAPv2): implemented in
  app/src/main/java/com/vpnstar/app/net (pure Java). Tested end-to-end only against a mock server
  (tools/MockTest.java), NOT yet against a real MikroTik.
- SSTP, PPTP: not implemented yet (shown as "coming soon").

## Run the protocol self-test on a PC (needs JDK 17+)
    javac -d out app/src/main/java/com/vpnstar/app/net/*.java tools/MockTest.java
    java -cp out com.vpnstar.app.net.MockTest
