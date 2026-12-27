package org.frdlss.telegramfix;

import android.content.Context;
import android.graphics.Typeface;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.BaseAdapter;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Set;
import android.os.SystemClock;
import android.view.animation.DecelerateInterpolator;
import java.util.List;

final class JournalAdapter extends BaseAdapter {
    static final class Entry {
        final String time, level, message;
        Entry(String time, String level, String message) { this.time = time; this.level = level; this.message = message; }
        String key() { return time + "\t" + level + "\t" + message; }
    }
    private static final int TIME = 0xff85858b, TEXT = 0xffc4c4c9, SUCCESS = 0xff23c668, WARNING = 0xffebb554;
    private final Context context;
    private final List<Entry> entries = new ArrayList<>();
    private final Set<String> fresh = new HashSet<>();
    private long animationDeadline;
    JournalAdapter(Context context) { this.context = context; }
    void replace(String raw) {
        String previousTail = entries.isEmpty() ? null : entries.get(entries.size() - 1).key();
        entries.clear(); fresh.clear();
        int tail = -1;
        for (String line : raw.split("\n")) {
            String[] parts = line.split("\t", 3);
            if (parts.length == 3) {
                Entry entry = new Entry(parts[0], parts[1], parts[2]);
                entries.add(entry);
                if (entry.key().equals(previousTail)) tail = entries.size() - 1;
            }
        }
        if (previousTail != null && tail >= 0) {
            for (int i = tail + 1; i < entries.size(); i++) fresh.add(entries.get(i).key());
        }
        animationDeadline = SystemClock.uptimeMillis() + 350;
        notifyDataSetChanged();
    }
    String plainText() {
        StringBuilder builder = new StringBuilder();
        for (Entry entry : entries) builder.append(entry.time).append("  ").append(entry.message).append('\n');
        return builder.toString();
    }
    @Override public int getCount() { return entries.size(); }
    @Override public Entry getItem(int position) { return entries.get(position); }
    @Override public long getItemId(int position) { return position; }
    private int dp(float n) { return Math.round(n * context.getResources().getDisplayMetrics().density); }
    private static final class Row {
        final TextView time, message;
        Row(TextView time, TextView message) { this.time = time; this.message = message; }
    }
    @Override public View getView(int position, View recycled, ViewGroup parent) {
        LinearLayout row;
        Row holder;
        if (recycled instanceof LinearLayout) {
            row = (LinearLayout) recycled;
            holder = (Row) row.getTag();
        } else {
            row = new LinearLayout(context);
            row.setLayoutParams(new android.widget.AbsListView.LayoutParams(-1, dp(26)));
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding(dp(1), 0, dp(5), 0);
            TextView time = new TextView(context); time.setTextColor(TIME); time.setTextSize(10.5f);
            time.setTypeface(Typeface.MONOSPACE); time.setSingleLine(true);
            row.addView(time, new LinearLayout.LayoutParams(dp(69), -2));
            TextView message = new TextView(context); message.setTextSize(12); message.setSingleLine(true);
            message.setEllipsize(TextUtils.TruncateAt.END);
            row.addView(message, new LinearLayout.LayoutParams(0, -2, 1));
            holder = new Row(time, message); row.setTag(holder);
        }
        Entry entry = getItem(position);
        holder.time.setText(entry.time);
        holder.message.setText(entry.message);
        holder.message.setTextColor("Success".equals(entry.level) ? SUCCESS : "Warning".equals(entry.level) ? WARNING : TEXT);
        row.animate().cancel(); row.setAlpha(1f); row.setTranslationY(0f);
        if (SystemClock.uptimeMillis() <= animationDeadline && fresh.remove(entry.key())) {
            row.setAlpha(.30f); row.setTranslationY(dp(3));
            row.animate().alpha(1f).translationY(0f).setDuration(180).setInterpolator(new DecelerateInterpolator()).start();
        }
        return row;
    }
}
