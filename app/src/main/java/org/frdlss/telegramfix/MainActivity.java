package org.frdlss.telegramfix;

import android.Manifest;
import android.animation.ValueAnimator;
import android.app.AlertDialog;
import android.app.Activity;
import android.app.Dialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.pm.ApplicationInfo;
import java.util.ArrayList;
import java.util.List;
import android.content.res.ColorStateList;
import android.graphics.drawable.ColorDrawable;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.provider.Settings;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.animation.DecelerateInterpolator;
import android.transition.AutoTransition;
import android.transition.TransitionManager;
import android.view.View;
import android.view.Window;
import android.view.WindowInsets;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.FrameLayout;
import android.widget.ListView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

public final class MainActivity extends Activity {
    private static final int BG = 0xff080808, CARD = 0xff101010, LINE = 0xff303030,
        WHITE = 0xfff4f4f4, MUTED = 0xffa7a7ab, BLUE = 0xff096fe2, GREEN = 0xff23c668, AMBER = 0xffebb554;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private SharedPreferences prefs;
    private TextView heading, detail, ip, count;
    private TextView batteryStatus;
    private View dot, journalBox;
    private LinearLayout outer, connectionSection;
    private ListView journalList;
    private JournalAdapter journalAdapter;
    private Boolean previousJournal;
    private int dotColor = MUTED;
    private ValueAnimator dotAnimator;
    private Button main, disable;
    private static final int BATTERY_REQUEST = 101;
    private static final int TELEGRAM_BATTERY_REQUEST = 102;
    private static final String[] TELEGRAM_PACKAGES = {
        "org.telegram.messenger", "org.telegram.messenger.web", "org.thunderdog.challegram"
    };
    private static final String BATTERY_OFFERED = "batteryExemptionOffered";
    private boolean pendingOpen;
    private boolean notificationPermissionPending;
    private boolean batteryRequestPending;
    private String telegramBatteryTarget;
    private boolean resumed;
    private Dialog batteryOffer;
    private String previousLogs = "";
    private String previousStatus = "";
    private final Runnable tick = new Runnable() {
        @Override public void run() { refresh(); ui.postDelayed(this, 1000); }
    };

    @Override public void onCreate(Bundle bundle) {
        super.onCreate(bundle);
        prefs = ProxyService.prefs(this);
        if (bundle != null) {
            pendingOpen = bundle.getBoolean("pendingOpen");
            notificationPermissionPending = bundle.getBoolean("notificationPermissionPending");
            batteryRequestPending = bundle.getBoolean("batteryRequestPending");
            telegramBatteryTarget = bundle.getString("telegramBatteryTarget");
        }
        restoreIfEnabled();
        render();
    }
    @Override protected void onResume() {
        super.onResume();
        resumed = true;
        ProxyService.windowVisible = true;
        ProxyService.showJournal = prefs.getBoolean("journal", false);
        restoreIfEnabled();
        updateBatteryStatus();
        ui.removeCallbacks(tick);
        ui.post(tick);
    }
    @Override protected void onPause() {
        resumed = false;
        ProxyService.windowVisible = false;
        ui.removeCallbacks(tick);
        super.onPause();
    }
    @Override protected void onSaveInstanceState(Bundle state) {
        state.putBoolean("pendingOpen", pendingOpen);
        state.putBoolean("notificationPermissionPending", notificationPermissionPending);
        state.putBoolean("batteryRequestPending", batteryRequestPending);
        state.putString("telegramBatteryTarget", telegramBatteryTarget);
        super.onSaveInstanceState(state);
    }
    @Override public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(requestCode, permissions, results);
        if (requestCode == 100) {
            notificationPermissionPending = false;
            refresh();
        }
    }
    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == BATTERY_REQUEST) {
            batteryRequestPending = false;
            ProxyService.settingChanged(this, batteryExempt()
                ? "Ограничения энергосбережения сняты."
                : "Ограничения энергосбережения оставлены. Изменить их можно в настройках.");
            updateBatteryStatus();
            refresh();
        } else if (requestCode == TELEGRAM_BATTERY_REQUEST) {
            batteryRequestPending = false;
            if (telegramBatteryTarget != null) {
                ProxyService.settingChanged(this, batteryExempt(telegramBatteryTarget)
                    ? "Ограничения энергосбережения Telegram сняты."
                    : "Ограничения энергосбережения Telegram оставлены. Их можно изменить в настройках.");
            }
            telegramBatteryTarget = null;
            refresh();
        }
    }
    private void restoreIfEnabled() {
        if (prefs.getBoolean("enabled", false) && "OFF".equals(ProxyService.phase)) {
            ProxyService.phase = "STARTING";
            ProxyService.send(this, ProxyService.START);
        }
    }
    private void fadeText(TextView view, String value, boolean animate) {
        view.animate().cancel();
        view.setAlpha(1f);
        if (value.contentEquals(view.getText())) return;
        if (!animate) { view.setText(value); return; }
        view.animate().alpha(0f).setDuration(65).withEndAction(() -> {
            view.setText(value);
            view.animate().alpha(1f).setDuration(125).setInterpolator(new DecelerateInterpolator()).start();
        }).start();
    }
    private void changeDot(int color, boolean animate) {
        if (dotAnimator != null) dotAnimator.cancel();
        if (!animate || dotColor == color) { dotColor = color; dot.setBackground(shape(color, 10, 0)); return; }
        GradientDrawable indicator = shape(dotColor, 10, 0);
        dot.setBackground(indicator);
        dotAnimator = ValueAnimator.ofArgb(dotColor, color);
        dotAnimator.setDuration(190);
        dotAnimator.addUpdateListener(value -> { dotColor = (Integer) value.getAnimatedValue(); indicator.setColor(dotColor); });
        dotAnimator.start();
    }
    private int dp(float value) { return Math.round(value * getResources().getDisplayMetrics().density); }
    private TextView text(String value, int size, int color, boolean bold) {
        TextView view = new TextView(this); view.setText(value); view.setTextSize(size); view.setTextColor(color);
        if (bold) view.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        return view;
    }
    private GradientDrawable shape(int color, int radius, int stroke) {
        GradientDrawable shape = new GradientDrawable(); shape.setColor(color); shape.setCornerRadius(dp(radius));
        if (stroke != 0) shape.setStroke(dp(1), stroke); return shape;
    }
    private Button button(String name, boolean primary) {
        Button button = new Button(this); button.setText(name); button.setTextColor(WHITE); button.setTextSize(15);
        button.setAllCaps(false); button.setElevation(0); button.setStateListAnimator(null);
        button.setMinHeight(dp(48)); button.setPadding(dp(13), 0, dp(13), 0);
        button.setBackground(new RippleDrawable(ColorStateList.valueOf(0x35ffffff), shape(primary ? BLUE : 0xff1a1a1a, 11, primary ? 0xff359aff : LINE), null));
        button.setOnTouchListener((v, event) -> {
            if (event.getActionMasked() == MotionEvent.ACTION_DOWN && v.isEnabled()) v.animate().scaleX(.97f).scaleY(.97f).setDuration(95).start();
            else if (event.getActionMasked() == MotionEvent.ACTION_UP || event.getActionMasked() == MotionEvent.ACTION_CANCEL) v.animate().scaleX(1f).scaleY(1f).setDuration(145).setInterpolator(new DecelerateInterpolator()).start();
            return false;
        });
        return button;
    }
    private LinearLayout column() { LinearLayout linear = new LinearLayout(this); linear.setOrientation(LinearLayout.VERTICAL); return linear; }
    private void space(LinearLayout parent, int height) { parent.addView(new View(this), new LinearLayout.LayoutParams(1, dp(height))); }
    private void center(LinearLayout parent, View view, int width, int height) {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(width < 0 ? width : dp(width), height < 0 ? height : dp(height));
        params.gravity = Gravity.CENTER_HORIZONTAL; parent.addView(view, params);
    }
    private void render() {
        ScrollView scroll = new ScrollView(this); scroll.setFillViewport(true); scroll.setBackgroundColor(BG);
        outer = column(); outer.setGravity(Gravity.CENTER_HORIZONTAL); outer.setPadding(dp(24), dp(20), dp(24), dp(22));
        scroll.addView(outer, new ScrollView.LayoutParams(-1, -2));
        scroll.setOnApplyWindowInsetsListener((view, insets) -> {
            if (Build.VERSION.SDK_INT >= 30) {
                android.graphics.Insets bars = insets.getInsets(WindowInsets.Type.systemBars());
                view.setPadding(bars.left, bars.top, bars.right, bars.bottom);
            }
            return insets;
        });
        setContentView(scroll);
        space(outer, 18);
        ImageView logo = new ImageView(this); logo.setImageResource(R.drawable.ic_fix); logo.setContentDescription("Telegram");
        center(outer, logo, 96, 96); space(outer, 14);
        TextView title = text("Telegram Android Fix", 28, WHITE, true); title.setGravity(Gravity.CENTER); center(outer, title, -1, -2);
        space(outer, 6);
        TextView subtitle = text("Локальная утилита для восстановления\nсоединения Telegram", 14, MUTED, false); subtitle.setGravity(Gravity.CENTER); center(outer, subtitle, -1, -2);
        space(outer, 28);
        LinearLayout status = column(); status.setPadding(dp(18), dp(17), dp(18), dp(17)); status.setBackground(shape(CARD, 14, LINE));
        center(outer, status, -1, -2);
        LinearLayout row = new LinearLayout(this); row.setGravity(Gravity.CENTER_VERTICAL);
        dot = new View(this); dot.setBackground(shape(MUTED, 10, 0)); row.addView(dot, new LinearLayout.LayoutParams(dp(12), dp(12)));
        LinearLayout words = column(); LinearLayout.LayoutParams wp = new LinearLayout.LayoutParams(0, -2, 1); wp.leftMargin = dp(13); row.addView(words, wp);
        heading = text("Готово к настройке", 19, WHITE, true); detail = text("Запустите локальный прокси для Telegram.", 13, MUTED, false);
        words.addView(heading); space(words, 4); words.addView(detail); status.addView(row); space(status, 15);
        View line = new View(this); line.setBackgroundColor(LINE); status.addView(line, new LinearLayout.LayoutParams(-1, dp(1))); space(status, 12);
        LinearLayout stats = new LinearLayout(this); stats.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout left = column(); left.addView(text("Локальный прокси", 12, MUTED, false)); ip = text("Не запущен", 15, WHITE, true); left.addView(ip);
        LinearLayout right = column(); right.addView(text("Соединения", 12, MUTED, false)); count = text("0", 15, WHITE, true); right.addView(count);
        stats.addView(left, new LinearLayout.LayoutParams(0, -2, 2)); stats.addView(right, new LinearLayout.LayoutParams(0, -2, 1)); status.addView(stats);
        space(outer, 24);
        main = button("Включить фикс", true); main.setOnClickListener(v -> mainAction()); center(outer, main, -1, 52);
        space(outer, 18);
        LinearLayout logBox = column(); logBox.setBackground(shape(CARD, 14, LINE)); logBox.setPadding(dp(12), dp(10), dp(12), dp(10)); journalBox = logBox;
        LinearLayout logHead = new LinearLayout(this); logHead.setGravity(Gravity.CENTER_VERTICAL);
        TextView logTitle = text("Журнал операций", 14, WHITE, true); logHead.addView(logTitle, new LinearLayout.LayoutParams(0, -2, 1));
        TextView copy = text("Копировать", 12, MUTED, false); copy.setPadding(dp(7), dp(8), dp(7), dp(8)); copy.setOnClickListener(v -> copy(journalAdapter.plainText())); logHead.addView(copy);
        TextView clear = text("Очистить", 12, MUTED, false); clear.setPadding(dp(7), dp(8), 0, dp(8));
        clear.setOnClickListener(v -> {
            ProxyService.log = ""; previousLogs = ""; journalAdapter.replace("");
            if (!"OFF".equals(ProxyService.phase)) ProxyService.send(this, ProxyService.CLEAR); else NativeBridge.clearLogs();
        });
        logHead.addView(clear); logBox.addView(logHead);
        View logLine = new View(this); logLine.setBackgroundColor(LINE); logBox.addView(logLine, new LinearLayout.LayoutParams(-1, dp(1)));
        space(logBox, 4);
        FrameLayout listFrame = new FrameLayout(this);
        journalList = new ListView(this); journalList.setDivider(null); journalList.setDividerHeight(0);
        journalList.setCacheColorHint(0x00000000); journalList.setSelector(new ColorDrawable(0x22ffffff));
        journalList.setVerticalScrollBarEnabled(true); journalList.setScrollbarFadingEnabled(true);
        journalList.setScrollBarStyle(View.SCROLLBARS_INSIDE_INSET);
        journalAdapter = new JournalAdapter(this); journalList.setAdapter(journalAdapter);
        journalList.setOnItemClickListener((parent, view, position, id) -> {
            JournalAdapter.Entry entry = journalAdapter.getItem(position);
            new AlertDialog.Builder(this).setTitle(entry.time).setMessage(entry.message)
                .setPositiveButton("Готово", null).setNeutralButton("Скопировать", (dialog, which) -> copy(entry.time + "  " + entry.message)).show();
        });
        journalList.setOnTouchListener((view, event) -> {
            int action = event.getActionMasked();
            if (action == MotionEvent.ACTION_DOWN || action == MotionEvent.ACTION_MOVE) view.getParent().requestDisallowInterceptTouchEvent(true);
            else if (action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL) view.getParent().requestDisallowInterceptTouchEvent(false);
            return false;
        });
        listFrame.addView(journalList, new FrameLayout.LayoutParams(-1, -1));
        TextView empty = text("Записи появятся после запуска.", 12, MUTED, false); empty.setPadding(dp(1), dp(7), 0, 0);
        listFrame.addView(empty, new FrameLayout.LayoutParams(-1, -1)); journalList.setEmptyView(empty);
        logBox.addView(listFrame, new LinearLayout.LayoutParams(-1, dp(156))); center(outer, journalBox, -1, -2);
        space(outer, 20);
        LinearLayout footer = new LinearLayout(this); footer.setGravity(Gravity.CENTER_VERTICAL); footer.setOrientation(LinearLayout.HORIZONTAL);
        disable = button("Отключить", false); disable.setOnClickListener(v -> { pendingOpen = false; ProxyService.send(this, ProxyService.STOP); });
        Button settings = button("Настройки", false); settings.setOnClickListener(v -> settings());
        footer.addView(disable, new LinearLayout.LayoutParams(0, dp(44), 1)); LinearLayout.LayoutParams sp = new LinearLayout.LayoutParams(0, dp(44), 1); sp.leftMargin = dp(8); footer.addView(settings, sp); center(outer, footer, -1, -2);
        space(outer, 10); TextView hint = text("При сбоях сбросьте маршруты в настройках.", 12, MUTED, false); hint.setGravity(Gravity.CENTER); center(outer, hint, -1, -2);
        refresh();
    }
    private void mainAction() {
        String phase = ProxyService.phase;
        if ("RUNNING".equals(phase)) { openTelegram(); return; }
        if ("STARTING".equals(phase) || "STOPPING".equals(phase)) return;
        pendingOpen = true;
        ProxyService.phase = "STARTING";
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            notificationPermissionPending = true;
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 100);
        }
        ProxyService.send(this, ProxyService.START); refresh();
    }
    private void continueFirstActivation() {
        if (!pendingOpen || !resumed || isFinishing() || isDestroyed()
            || notificationPermissionPending || batteryRequestPending || batteryOffer != null
            || !"RUNNING".equals(ProxyService.phase) || ProxyService.link().isEmpty()) return;
        if (!prefs.getBoolean(BATTERY_OFFERED, false)) {
            if (batteryExempt()) {
                prefs.edit().putBoolean(BATTERY_OFFERED, true).apply();
            } else {
                offerBatteryExemption();
                return;
            }
        }
        List<String> clients = telegramClients(true);
        if (!clients.isEmpty()) {
            offerTelegramBattery(clients, true);
            return;
        }
        pendingOpen = false;
        offerTelegram();
    }
    private void offerBatteryExemption() {
        Dialog dialog = new Dialog(this); dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        batteryOffer = dialog;
        LinearLayout content = column(); content.setPadding(dp(21), dp(21), dp(21), dp(18)); content.setBackground(shape(CARD, 16, LINE));
        content.addView(text("Работа в фоне", 22, WHITE, true)); space(content, 9);
        content.addView(text("Разреши фиксу работать без ограничений энергосбережения, чтобы Android не прерывал соединение при выключенном экране. Фикс освобождает процессор во время простоя.", 14, MUTED, false)); space(content, 19);
        Button allow = button("Снять ограничения", true);
        allow.setOnClickListener(v -> {
            prefs.edit().putBoolean(BATTERY_OFFERED, true).apply();
            batteryRequestPending = true;
            dialog.dismiss();
            try {
                startActivityForResult(new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:" + getPackageName())), BATTERY_REQUEST);
            } catch (android.content.ActivityNotFoundException | SecurityException e) {
                try {
                    startActivityForResult(new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS), BATTERY_REQUEST);
                } catch (android.content.ActivityNotFoundException | SecurityException unavailable) {
                    batteryRequestPending = false;
                    Toast.makeText(this, "Настройки энергосбережения недоступны на этом устройстве.", Toast.LENGTH_SHORT).show();
                    continueFirstActivation();
                }
            }
        });
        content.addView(allow); space(content, 8);
        Button later = button("Позже", false);
        later.setOnClickListener(v -> {
            prefs.edit().putBoolean(BATTERY_OFFERED, true).apply();
            dialog.dismiss();
        });
        content.addView(later);
        dialog.setOnCancelListener(ignored -> prefs.edit().putBoolean(BATTERY_OFFERED, true).apply());
        dialog.setOnDismissListener(ignored -> {
            if (batteryOffer == dialog) batteryOffer = null;
            continueFirstActivation();
        });
        showDialog(dialog, content, content);
    }
    private void offerTelegram() {
        if (ProxyService.link().isEmpty() || isFinishing()) return;
        Dialog dialog = new Dialog(this); dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        LinearLayout content = column(); content.setPadding(dp(21), dp(21), dp(21), dp(18)); content.setBackground(shape(CARD, 16, LINE));
        content.addView(text("Подключить Telegram", 22, WHITE, true)); space(content, 9);
        content.addView(text("Фикс включён и продолжит работать в фоне после закрытия окна. Открой Telegram и подтверди добавление локального прокси.", 14, MUTED, false)); space(content, 19);
        Button open = button("Открыть Telegram", true); open.setOnClickListener(v -> { dialog.dismiss(); openTelegram(); }); content.addView(open); space(content, 8);
        Button later = button("Позже", false); later.setOnClickListener(v -> dialog.dismiss()); content.addView(later);
        showDialog(dialog, content, content);
    }
    private void showDialog(Dialog dialog, View root, View animated) {
        dialog.setContentView(root); dialog.show();
        if (dialog.getWindow() != null) { dialog.getWindow().setBackgroundDrawableResource(android.R.color.transparent); dialog.getWindow().setLayout(Math.min(getResources().getDisplayMetrics().widthPixels - dp(32), dp(460)), -2); }
        animated.setAlpha(0f); animated.setScaleX(.97f); animated.setScaleY(.97f);
        animated.animate().alpha(1f).scaleX(1f).scaleY(1f).setDuration(190).setInterpolator(new DecelerateInterpolator()).start();
    }
    private void openTelegram() {
        String link = ProxyService.link(); if (link.isEmpty()) return;
        try { startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(link))); }
        catch (android.content.ActivityNotFoundException e) { copy(link); Toast.makeText(this, "Откройте Telegram и вставьте ссылку прокси.", Toast.LENGTH_LONG).show(); }
    }
    private void copy(String value) {
        if (value.isEmpty()) return;
        ClipData clip = ClipData.newPlainText("Telegram Fix", value);
        if (value.startsWith("tg://proxy?")) {
            android.os.PersistableBundle extras = new android.os.PersistableBundle();
            extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
            clip.getDescription().setExtras(extras);
        }
        getSystemService(ClipboardManager.class).setPrimaryClip(clip);
        Toast.makeText(this, "Скопировано", Toast.LENGTH_SHORT).show();
    }
    private void refresh() {
        if (heading == null) return;
        String phase = ProxyService.phase; int port = ProxyService.port, active = ProxyService.connections;
        boolean running = "RUNNING".equals(phase); boolean busy = "STARTING".equals(phase) || "STOPPING".equals(phase);
        int color = MUTED; String title = "Готово к настройке", message = "Запустите локальный прокси для Telegram.";
        if ("STARTING".equals(phase)) { color = AMBER; title = "Запускаем фикс"; message = "Проверяем локальное подключение."; }
        else if ("STOPPING".equals(phase)) { title = "Отключаем фикс"; message = "Завершаем соединения."; }
        else if ("ERROR".equals(phase)) { color = AMBER; title = "Ошибка подключения"; message = ProxyService.error; }
        else if (running) { color = GREEN; title = active > 0 ? "Telegram подключён" : "Прокси включён"; message = active > 0 ? "Соединение с дата-центром установлено." : ProxyService.probing ? "Проверяем маршруты Telegram." : "Ожидаем подключения Telegram."; }
        boolean linked = running && prefs.getInt("linkedPort", 0) == port;
        String statusKey = phase + "|" + port + "|" + active + "|" + message + "|" + linked;
        if (!statusKey.equals(previousStatus)) {
            boolean animate = !previousStatus.isEmpty(); previousStatus = statusKey;
            fadeText(heading, title, animate); fadeText(detail, message, animate);
            changeDot(color, animate);
            fadeText(ip, running ? "127.0.0.1:" + port : "Не запущен", animate);
            fadeText(count, Integer.toString(active), animate);
            main.setText(busy ? ("STARTING".equals(phase) ? "Запускаем…" : "Отключаем…") : running ? (linked ? "Фикс включён" : "Настроить подключение") : "Включить фикс");
            main.setEnabled(!busy && !linked);
            main.animate().alpha(busy || linked ? .60f : 1f).scaleX(1f).scaleY(1f).setDuration(160).start();
            disable.setEnabled(!"OFF".equals(phase) && !"STOPPING".equals(phase));
            disable.animate().alpha(disable.isEnabled() ? 1f : .45f).setDuration(150).start();
        }
        if (connectionSection != null) connectionSection.setVisibility(running && port > 0 ? View.VISIBLE : View.GONE);
        boolean show = prefs.getBoolean("journal", false);
        if (previousJournal == null || previousJournal != show) {
            if (previousJournal != null) TransitionManager.beginDelayedTransition(outer, new AutoTransition().setDuration(190));
            previousJournal = show; journalBox.setVisibility(show ? View.VISIBLE : View.GONE);
        }
        if (show && !previousLogs.equals(ProxyService.log)) {
            int first = journalList.getFirstVisiblePosition();
            View top = journalList.getChildAt(0);
            int offset = top == null ? 0 : top.getTop();
            boolean bottom = journalAdapter.getCount() == 0 || journalList.getLastVisiblePosition() >= journalAdapter.getCount() - 1;
            previousLogs = ProxyService.log; journalAdapter.replace(previousLogs);
            if (bottom) journalList.setSelection(Math.max(0, journalAdapter.getCount() - 1));
            else journalList.setSelectionFromTop(Math.min(first, Math.max(0, journalAdapter.getCount() - 1)), offset);
        }
        if (pendingOpen && running) continueFirstActivation();
    }
    private boolean batteryExempt() { return batteryExempt(getPackageName()); }
    private boolean batteryExempt(String packageName) {
        PowerManager manager = getSystemService(PowerManager.class);
        return manager != null && manager.isIgnoringBatteryOptimizations(packageName);
    }
    private List<String> telegramClients(boolean firstOffer) {
        List<String> clients = new ArrayList<>();
        for (String packageName : TELEGRAM_PACKAGES) {
            try {
                ApplicationInfo info = getPackageManager().getApplicationInfo(packageName, 0);
                if (!info.enabled) continue;
                if (firstOffer && (batteryExempt(packageName)
                    || prefs.getBoolean("telegramBatteryOffered." + packageName, false))) continue;
                clients.add(packageName);
            } catch (PackageManager.NameNotFoundException ignored) { }
        }
        return clients;
    }
    private String telegramClientName(String packageName) {
        if ("org.telegram.messenger.web".equals(packageName)) return "Telegram (с сайта)";
        if ("org.thunderdog.challegram".equals(packageName)) return "Telegram X";
        return "Telegram (Google Play)";
    }
    private void markTelegramBatteryOffered(List<String> clients) {
        SharedPreferences.Editor editor = prefs.edit();
        for (String packageName : clients) editor.putBoolean("telegramBatteryOffered." + packageName, true);
        editor.apply();
    }
    private void openTelegramBattery(String packageName) {
        telegramBatteryTarget = packageName;
        batteryRequestPending = true;
        try {
            startActivityForResult(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.parse("package:" + packageName)), TELEGRAM_BATTERY_REQUEST);
        } catch (android.content.ActivityNotFoundException | SecurityException e) {
            batteryRequestPending = false;
            telegramBatteryTarget = null;
            Toast.makeText(this, "Не удалось открыть настройки Telegram.", Toast.LENGTH_SHORT).show();
            continueFirstActivation();
        }
    }
    private void offerTelegramBattery(List<String> clients, boolean firstOffer) {
        Dialog dialog = new Dialog(this); dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        batteryOffer = dialog;
        LinearLayout content = column(); content.setPadding(dp(21), dp(21), dp(21), dp(18)); content.setBackground(shape(CARD, 16, LINE));
        content.addView(text("Уведомления Telegram", 22, WHITE, true)); space(content, 9);
        content.addView(text("Чтобы сообщения приходили при выключенном экране, открой настройки Telegram. В разделе «Батарея» выбери «Без ограничений». Также разреши уведомления, если они отключены.", 14, MUTED, false)); space(content, 19);
        for (String packageName : clients) {
            Button open = button(clients.size() == 1 ? "Настроить Telegram" : telegramClientName(packageName), true);
            open.setOnClickListener(v -> {
                if (firstOffer) markTelegramBatteryOffered(clients);
                batteryRequestPending = true;
                dialog.dismiss();
                openTelegramBattery(packageName);
            });
            content.addView(open); space(content, 8);
        }
        Button later = button("Позже", false);
        later.setOnClickListener(v -> {
            if (firstOffer) markTelegramBatteryOffered(clients);
            dialog.dismiss();
        });
        content.addView(later);
        dialog.setOnCancelListener(ignored -> { if (firstOffer) markTelegramBatteryOffered(clients); });
        dialog.setOnDismissListener(ignored -> {
            if (batteryOffer == dialog) batteryOffer = null;
            if (firstOffer) continueFirstActivation();
        });
        showDialog(dialog, content, content);
    }
    private void updateBatteryStatus() {
        if (batteryStatus != null) batteryStatus.setText(batteryExempt()
            ? "Ограничения энергосбережения сняты." : "Android может ограничивать подключение при выключенном экране.");
    }
    private void openBatterySettings() {
        try {
            if (!batteryExempt()) {
                startActivity(new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:" + getPackageName())));
            } else {
                startActivity(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:" + getPackageName())));
            }
        } catch (android.content.ActivityNotFoundException | SecurityException e) {
            startActivity(new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS));
        }
    }
    private void settings() {
        Dialog dialog = new Dialog(this); dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        ScrollView scroll = new ScrollView(this); LinearLayout content = column(); content.setPadding(dp(21), dp(21), dp(21), dp(19)); content.setBackground(shape(CARD, 16, LINE)); scroll.addView(content);
        content.addView(text("Настройки", 23, WHITE, true)); space(content, 14);
        Switch logs = new Switch(this); logs.setText("Показывать журнал операций"); logs.setTextColor(WHITE); logs.setChecked(prefs.getBoolean("journal", false));
        logs.setOnCheckedChangeListener((b, value) -> { prefs.edit().putBoolean("journal", value).apply(); ProxyService.showJournal = value; ProxyService.settingChanged(this, value ? "Журнал операций включён." : "Журнал операций отключён."); refresh(); }); content.addView(logs); space(content, 8);
        Switch auto = new Switch(this); auto.setText("Запускать после включения телефона"); auto.setTextColor(WHITE); auto.setChecked(prefs.getBoolean("autostart", false));
        auto.setOnCheckedChangeListener((b, value) -> { prefs.edit().putBoolean("autostart", value).apply(); ProxyService.settingChanged(this, value ? "Автозапуск Android включён." : "Автозапуск Android отключён."); }); content.addView(auto); space(content, 8);
        content.addView(text("Фикс работает в фоне, даже если закрыть окно. Отключение доступно в приложении и уведомлении.", 13, MUTED, false)); space(content, 15);
        content.addView(text("Работа в фоне", 17, WHITE, true)); space(content, 5);
        Switch screen = new Switch(this); screen.setText("Защита при выключенном экране"); screen.setTextColor(WHITE);
        screen.setChecked(prefs.getBoolean("screenOffProtection", true));
        screen.setOnCheckedChangeListener((b, value) -> {
            prefs.edit().putBoolean("screenOffProtection", value).apply();
            ProxyService.settingChanged(this, value ? "Защита при выключенном экране включена." : "Защита при выключенном экране отключена.");
        });
        content.addView(screen);
        content.addView(text("Удерживает процессор при передаче данных и восстановлении связи. После 15 секунд без трафика телефон может перейти в глубокий сон.", 13, MUTED, false)); space(content, 8);
        batteryStatus = text("", 13, MUTED, false); content.addView(batteryStatus); updateBatteryStatus(); space(content, 8);
        Button battery = button("Настройки энергосбережения", false);
        battery.setOnClickListener(v -> openBatterySettings()); content.addView(battery); space(content, 8);
        List<String> telegramApps = telegramClients(false);
        if (!telegramApps.isEmpty()) {
            Button telegramBattery = button("Энергосбережение Telegram", false);
            telegramBattery.setOnClickListener(v -> {
                dialog.dismiss();
                offerTelegramBattery(telegramApps, false);
            });
            content.addView(telegramBattery); space(content, 8);
        }
        space(content, 10);
        LinearLayout actions = column(); connectionSection = actions;
        actions.addView(text("Подключение", 17, WHITE, true)); space(actions, 7);
        Button open = button("Открыть Telegram и добавить прокси", true); open.setOnClickListener(v -> { dialog.dismiss(); openTelegram(); }); actions.addView(open); space(actions, 7);
        Button copy = button("Скопировать ссылку подключения", false); copy.setOnClickListener(v -> copy(ProxyService.link())); actions.addView(copy); space(actions, 18);
        actions.setVisibility("RUNNING".equals(ProxyService.phase) && ProxyService.port != 0 ? View.VISIBLE : View.GONE);
        content.addView(actions);
        content.addView(text("Маршруты", 17, WHITE, true)); space(content, 5);
        content.addView(text("Сбросьте сохранённые пути при проблемах с соединением. Фикс выполнит повторный поиск.", 13, MUTED, false)); space(content, 8);
        Button reset = button("Очистить маршруты и перезапустить", false); reset.setOnClickListener(v -> { dialog.dismiss(); ProxyService.send(this, ProxyService.RESET); refresh(); }); content.addView(reset); space(content, 18);
        Button done = button("Готово", false); done.setOnClickListener(v -> dialog.dismiss()); content.addView(done);
        dialog.setOnDismissListener(ignored -> { if (connectionSection == actions) connectionSection = null; batteryStatus = null; });
        showDialog(dialog, scroll, content);
    }
}
