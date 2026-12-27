package org.frdlss.telegramfix;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.IntentFilter;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.IBinder;
import android.os.PowerManager;
import android.os.SystemClock;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.ScheduledFuture;
import java.util.Objects;

public final class ProxyService extends Service {
    static final String START = "org.frdlss.telegramfix.START";
    static final String STOP = "org.frdlss.telegramfix.STOP";
    static final String RESET = "org.frdlss.telegramfix.RESET";
    static final String CLEAR = "org.frdlss.telegramfix.CLEAR";
    static final String NOTE = "org.frdlss.telegramfix.NOTE";
    static final String PREFS = "settings";
    static final String CHANNEL = "proxy";
    static final int NOTIFICATION = 100;
    static volatile String phase = "OFF";
    static volatile String error = "";
    static volatile String log = "";
    static volatile String secret = "";
    static volatile boolean showJournal = false;
    static volatile boolean windowVisible = false;
    static volatile int port = 0;
    static volatile int connections = 0;
    static volatile boolean probing = false;
    private final ScheduledExecutorService worker = Executors.newSingleThreadScheduledExecutor();
    private boolean wanted;
    private volatile boolean destroyed;
    private PowerManager power;
    private PowerManager.WakeLock wakeLock;
    private BroadcastReceiver screenReceiver;
    private boolean screenOff;
    private long wakeLeaseAt;
    private static final long TRAFFIC_GRACE_MS = 15000;
    private static volatile ProxyService currentService;
    private long wakeGraceUntil;
    private long lastTrafficAt;
    private long wakeReleaseAt;
    private ScheduledFuture<?> wakeRelease;
    private int connecting;
    private boolean online;
    private String lastNetworkDescription = "";
    private ScheduledFuture<?> networkUpdate;
    private long retryAt;
    private int lastNotificationConnections = -1;
    private ConnectivityManager connectivity;
    private Network lastNetwork;
    private ConnectivityManager.NetworkCallback networkCallback;

    private String networkDescription(Network network) {
        if (network == null || connectivity == null) return "сеть отсутствует";
        NetworkCapabilities capabilities = connectivity.getNetworkCapabilities(network);
        LinkProperties properties = connectivity.getLinkProperties(network);
        String type = "другая сеть";
        if (capabilities != null) {
            if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) type = "VPN";
            else if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) type = "мобильный интернет";
            else if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) type = "Wi-Fi";
            else if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) type = "Ethernet";
        }
        boolean ipv4 = false, ipv6 = false;
        if (properties != null) {
            for (LinkAddress link : properties.getLinkAddresses()) {
                if (link.getAddress() instanceof Inet4Address) ipv4 = true;
                else if (link.getAddress() instanceof Inet6Address && !link.getAddress().isLinkLocalAddress()) ipv6 = true;
            }
        }
        String nat64 = android.os.Build.VERSION.SDK_INT >= 30 && properties != null && properties.getNat64Prefix() != null ? " · NAT64" : "";
        return type + " · IPv4=" + (ipv4 ? "да" : "нет") + " · IPv6=" + (ipv6 ? "да" : "нет") + nat64;
    }
    private void watchNetwork() {
        connectivity = getSystemService(ConnectivityManager.class);
        if (connectivity == null) return;
        lastNetwork = connectivity.getActiveNetwork();
        lastNetworkDescription = networkDescription(lastNetwork);
        online = lastNetwork != null;
        networkCallback = new ConnectivityManager.NetworkCallback() {
            @Override public void onAvailable(Network network) { scheduleNetworkUpdate(); }
            @Override public void onLost(Network network) { scheduleNetworkUpdate(); }
            @Override public void onCapabilitiesChanged(Network network, NetworkCapabilities capabilities) { scheduleNetworkUpdate(); }
            @Override public void onLinkPropertiesChanged(Network network, LinkProperties properties) { scheduleNetworkUpdate(); }
        };
        connectivity.registerDefaultNetworkCallback(networkCallback);
    }
    private void scheduleNetworkUpdate() {
        try {
            worker.execute(() -> {
                if (destroyed) return;
                if (networkUpdate != null) networkUpdate.cancel(false);
                networkUpdate = worker.schedule(this::updateNetwork, 500, TimeUnit.MILLISECONDS);
            });
        } catch (java.util.concurrent.RejectedExecutionException ignored) { }
    }
    private void updateNetwork() {
        if (connectivity == null) return;
        Network current = connectivity.getActiveNetwork();
        String description = networkDescription(current);
        if (Objects.equals(current, lastNetwork) && description.equals(lastNetworkDescription)) return;
        lastNetwork = current;
        lastNetworkDescription = description;
        online = current != null;
        if (wanted) {
            lastNotificationConnections = -1;
            NativeBridge.networkChanged(description, online);
            if (online) wakeGraceUntil = SystemClock.elapsedRealtime() + 20000;
            if ("ERROR".equals(phase) && online) startNative();
            else poll();
        }
    }

    private void watchScreen() {
        power = getSystemService(PowerManager.class);
        screenOff = power != null && !power.isInteractive();
        if (power != null) {
            wakeLock = power.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "TelegramAndroidFix:proxy");
            wakeLock.setReferenceCounted(false);
        }
        screenReceiver = new BroadcastReceiver() {
            @Override public void onReceive(Context context, Intent intent) {
                try { worker.execute(() -> {
                    if (destroyed) return;
                    screenOff = power != null && !power.isInteractive();
                    NativeBridge.screenOff(screenOff);
                    poll();
                }); } catch (java.util.concurrent.RejectedExecutionException ignored) { }
            }
        };
        IntentFilter filter = new IntentFilter(Intent.ACTION_SCREEN_ON);
        filter.addAction(Intent.ACTION_SCREEN_OFF);
        if (android.os.Build.VERSION.SDK_INT >= 33) registerReceiver(screenReceiver, filter, Context.RECEIVER_NOT_EXPORTED);
        else registerReceiver(screenReceiver, filter);
    }

    static void onNativeTraffic(long at) {
        ProxyService service = currentService;
        if (service == null || service.destroyed) return;
        try {
            service.worker.execute(() -> {
                if (!service.wanted || service.destroyed) return;
                service.lastTrafficAt = Math.max(service.lastTrafficAt, at);
                service.updateWakeLock();
            });
        } catch (java.util.concurrent.RejectedExecutionException ignored) { }
    }
    private synchronized void cancelWakeRelease() {
        if (wakeRelease != null) wakeRelease.cancel(false);
        wakeRelease = null;
        wakeReleaseAt = 0;
    }
    private synchronized void releaseWakeLock() {
        cancelWakeRelease();
        if (wakeLock != null && wakeLock.isHeld()) wakeLock.release();
        wakeLeaseAt = 0;
    }
    private synchronized void updateWakeLock() {
        long now = SystemClock.elapsedRealtime();
        long trafficDeadline = lastTrafficAt == 0 ? 0 : lastTrafficAt + TRAFFIC_GRACE_MS;
        long deadline = Math.max(wakeGraceUntil, trafficDeadline);
        boolean busy = connecting > 0 || probing;
        boolean needed = !destroyed && wanted && online && screenOff
            && ("RUNNING".equals(phase) || "STARTING".equals(phase))
            && prefs(this).getBoolean("screenOffProtection", true)
            && (busy || now < deadline);
        if (!needed || wakeLock == null) {
            releaseWakeLock();
            return;
        }
        // A bounded lease is renewed only while the user-enabled proxy has work.
        if (!wakeLock.isHeld() || now - wakeLeaseAt >= 45000) {
            if (wakeLock.isHeld()) wakeLock.release();
            wakeLock.acquire(60000);
            wakeLeaseAt = now;
        }
        // Release as soon as the last actual transfer has aged out. Recheck
        // native counters in case a notification was coalesced during a burst.
        if (busy) {
            cancelWakeRelease();
        } else if (wakeReleaseAt != deadline) {
            cancelWakeRelease();
            wakeReleaseAt = deadline;
            wakeRelease = worker.schedule(() -> {
                synchronized (this) { wakeReleaseAt = 0; wakeRelease = null; }
                poll();
            }, Math.max(1, deadline - now), TimeUnit.MILLISECONDS);
        }
    }
    private void schedulePoll(long delay) {
        if (destroyed) return;
        worker.schedule(() -> {
            if (destroyed) return;
            poll();
            long next = windowVisible ? 2 : (screenOff
                ? ((wakeLock != null && wakeLock.isHeld()) || "ERROR".equals(phase) ? 5 : 30)
                : 5);
            schedulePoll(next);
        }, delay, TimeUnit.SECONDS);
    }

    static SharedPreferences prefs(Context context) {
        return context.getSharedPreferences(PREFS, MODE_PRIVATE);
    }
    static void send(Context context, String action) {
        Intent intent = new Intent(context, ProxyService.class).setAction(action);
        if (START.equals(action) || RESET.equals(action)) context.startForegroundService(intent);
        else context.startService(intent);
    }
    static void settingChanged(Context context, String message) {
        if ("OFF".equals(phase)) {
            NativeBridge.note(message);
            log = NativeBridge.logs();
        } else {
            context.startService(new Intent(context, ProxyService.class).setAction(NOTE).putExtra("message", message));
        }
    }
    static String link() {
        int current = port;
        String key = secret;
        if (current == 0 || key.isEmpty()) return "";
        return "tg://proxy?server=127.0.0.1&port=" + current + "&secret=dd" + key;
    }
    @Override public void onCreate() {
        super.onCreate();
        currentService = this;
        NotificationManager manager = getSystemService(NotificationManager.class);
        NotificationChannel channel = new NotificationChannel(CHANNEL, "Telegram Fix", NotificationManager.IMPORTANCE_LOW);
        channel.setDescription("Работа локального MTProto-прокси");
        manager.createNotificationChannel(channel);
        watchNetwork();
        watchScreen();
        schedulePoll(1);
    }
    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? START : intent.getAction();
        if (STOP.equals(action)) {
            prefs(this).edit().putBoolean("enabled", false).apply();
            phase = "STOPPING";
            worker.execute(() -> {
                wanted = false;
                releaseWakeLock();
                connecting = 0;
                lastTrafficAt = 0;
                wakeGraceUntil = 0;
                NativeBridge.stop();
                port = 0; connections = 0; probing = false; secret = "";
                phase = "OFF";
                if (windowVisible) log = NativeBridge.logs();
                stopForeground(STOP_FOREGROUND_REMOVE);
                stopSelfResult(startId);
            });
            return START_NOT_STICKY;
        }
        if (CLEAR.equals(action)) {
            worker.execute(() -> { NativeBridge.clearLogs(); log = ""; });
            return START_STICKY;
        }
        if (NOTE.equals(action)) {
            String message = intent.getStringExtra("message");
            if (message != null) worker.execute(() -> { NativeBridge.note(message); updateWakeLock(); if (windowVisible) log = NativeBridge.logs(); });
            return START_STICKY;
        }
        // A sticky restart must respect the last user choice.
        if (intent == null && !prefs(this).getBoolean("enabled", false)) {
            stopSelfResult(startId);
            return START_NOT_STICKY;
        }
        prefs(this).edit().putBoolean("enabled", true).apply();
        startForeground(NOTIFICATION, notification("Запуск локального прокси"));
        phase = "STARTING";
        worker.execute(() -> {
            wanted = true;
            if (intent == null) NativeBridge.note("Сервис восстановлен Android после завершения процесса.");
            NativeBridge.note(prefs(this).getBoolean("autostart", false) ? "Автозапуск Android включён." : "Автозапуск Android отключён.");
            NativeBridge.note(prefs(this).getBoolean("journal", false) ? "Журнал операций включён." : "Журнал операций отключён.");
            if (RESET.equals(action)) {
                String result = NativeBridge.resetRoutes(getFilesDir().getAbsolutePath());
                if (!result.isEmpty()) { fail(result); return; }
                port = 0; connections = 0; secret = "";
            }
            startNative();
        });
        return START_STICKY;
    }
    private void startNative() {
        if (!wanted) return;
        phase = "STARTING";
        error = "";
        if (connectivity != null) {
            lastNetwork = connectivity.getActiveNetwork();
            lastNetworkDescription = networkDescription(lastNetwork);
            online = lastNetwork != null;
        }
        NativeBridge.screenOff(screenOff);
        NativeBridge.networkChanged(lastNetworkDescription, online);
        lastTrafficAt = 0;
        wakeGraceUntil = SystemClock.elapsedRealtime() + 15000;
        updateWakeLock();
        int preferred = prefs(this).getInt("port", 1443);
        String result = NativeBridge.start(getFilesDir().getAbsolutePath(), preferred);
        if (result == null || result.startsWith("ERROR\t")) {
            fail(result == null ? "Ошибка запуска" : result.substring(6));
            return;
        }
        String[] parts = result.split("\t", 2);
        if (parts.length != 2) { fail("Некорректный ответ сетевого ядра"); return; }
        int actual = Integer.parseInt(parts[0]);
        SharedPreferences.Editor editor = prefs(this).edit().putInt("port", actual);
        if (actual != preferred) editor.putInt("linkedPort", 0);
        editor.apply();
        secret = parts[1];
        port = actual;
        phase = "RUNNING";
        lastNotificationConnections = -1;
        poll();
    }
    private void fail(String message) {
        error = message;
        phase = "ERROR";
        port = 0; connections = 0; probing = false; secret = "";
        connecting = 0;
        releaseWakeLock();
        retryAt = SystemClock.elapsedRealtime() + 20000;
        getSystemService(NotificationManager.class).notify(NOTIFICATION, notification("Ошибка. Повторим через 20 секунд"));
    }
    private void poll() {
        try {
            if (windowVisible && showJournal) log = NativeBridge.logs();
            if (!wanted) return;
            if ("ERROR".equals(phase)) {
                if (online && SystemClock.elapsedRealtime() >= retryAt) startNative();
                return;
            }
            if (!"RUNNING".equals(phase)) return;
            String result = NativeBridge.status();
            String[] parts = result == null ? new String[0] : result.split("\t");
            if (parts.length != 5 || Integer.parseInt(parts[0]) == 0) {
                fail("Локальный прокси завершился"); return;
            }
            connections = Integer.parseInt(parts[1]);
            probing = Boolean.parseBoolean(parts[2]);
            connecting = Integer.parseInt(parts[3]);
            lastTrafficAt = Math.max(lastTrafficAt, Long.parseLong(parts[4]));
            if (connections > 0 && prefs(this).getInt("linkedPort", 0) != port) prefs(this).edit().putInt("linkedPort", port).apply();
            if (lastNotificationConnections != connections) {
                lastNotificationConnections = connections;
                getSystemService(NotificationManager.class).notify(NOTIFICATION,
                    notification(!online ? "Фикс включён · ожидание сети" : connections > 0 ? "Telegram подключён · " + connections : "Фикс включён · ожидание Telegram"));
            }
        } catch (RuntimeException e) { fail(e.getMessage() == null ? "Ошибка локального прокси" : e.getMessage()); }
        finally { updateWakeLock(); }
    }
    private Notification notification(String detail) {
        int flags = PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE;
        PendingIntent open = PendingIntent.getActivity(this, 1, new Intent(this, MainActivity.class), flags);
        PendingIntent stop = PendingIntent.getService(this, 2, new Intent(this, ProxyService.class).setAction(STOP), flags);
        return new Notification.Builder(this, CHANNEL).setSmallIcon(R.drawable.ic_notification)
            .setContentTitle("Telegram Android Fix").setContentText(detail).setContentIntent(open)
            .setOngoing(true).setOnlyAlertOnce(true).addAction(new Notification.Action.Builder(null, "Отключить", stop).build()).build();
    }
    @Override public void onTaskRemoved(Intent rootIntent) {
        super.onTaskRemoved(rootIntent);
        if (prefs(this).getBoolean("enabled", false)) {
            try {
                worker.execute(() -> {
                    if (wanted) NativeBridge.note("Окно закрыто. Фикс продолжает работу в фоне.");
                });
            } catch (java.util.concurrent.RejectedExecutionException ignored) { }
        }
    }
    @Override public void onDestroy() {
        destroyed = true;
        if (currentService == this) currentService = null;
        releaseWakeLock();
        if (screenReceiver != null) unregisterReceiver(screenReceiver);
        if (connectivity != null && networkCallback != null) connectivity.unregisterNetworkCallback(networkCallback);
        worker.execute(() -> { if (wanted) { wanted = false; NativeBridge.stop(); port = 0; connections = 0; connecting = 0; probing = false; secret = ""; phase = "OFF"; } });
        worker.shutdown();
        super.onDestroy();
    }
    @Override public IBinder onBind(Intent intent) { return null; }
}
