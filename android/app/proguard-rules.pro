# Keep the JNI bridge class and native entry points matched by name in libnostr_vpn_app_core.so.
-keep class org.nostrvpn.app.core.NativeCore {
    native <methods>;
}
