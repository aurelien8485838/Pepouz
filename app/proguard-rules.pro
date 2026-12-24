# JNI uses the exact Java class and method names. Preserve JNI entry points in the unified Release APK.
-keep class fr.pepouz.app.MultiTcp { native <methods>; }
