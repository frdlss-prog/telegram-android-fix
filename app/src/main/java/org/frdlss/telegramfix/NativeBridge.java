package org.frdlss.telegramfix;

final class NativeBridge {
    static { System.loadLibrary("telegram_android_fix"); }
    static native String start(String directory, int port);
    static native void stop();
    static native String status();
    static native String logs();
    static native void clearLogs();
    static native void note(String message);
    static native void networkChanged(String description, boolean available);
    static native void screenOff(boolean off);
    static native String resetRoutes(String directory);
    static void onTraffic(long at) { ProxyService.onNativeTraffic(at); }
    private NativeBridge() {}
}
