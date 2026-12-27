package org.frdlss.telegramfix;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

public final class BootReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context context, Intent intent) {
        if (!Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())) return;
        if (ProxyService.prefs(context).getBoolean("autostart", false) && ProxyService.prefs(context).getBoolean("enabled", false)) {
            try { ProxyService.send(context, ProxyService.START); } catch (IllegalStateException ignored) { }
        }
    }
}
