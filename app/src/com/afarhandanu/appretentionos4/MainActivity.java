package com.afarhandanu.appretentionos4;

import android.app.Activity;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.os.Bundle;
import android.text.Editable;
import android.text.TextWatcher;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.BaseAdapter;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;
import android.widget.Toast;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Simple app-picker UI for AppRetentionOS4.
 * Selected package names are saved to MODE_WORLD_READABLE SharedPreferences
 * (intercepted by LSPosed's New XSharedPreferences API).
 *
 * Unselected apps are bypassed completely by system_server / PowerKeeper hooks.
 */
public class MainActivity extends Activity {

    public static final String PREFS_NAME = "whitelist";
    public static final String KEY_PACKAGES = "packages";

    private static class AppEntry {
        String label;
        String packageName;
        Drawable icon;
        boolean isSystem;
        boolean selected;
    }

    private SharedPreferences prefs;
    private final Set<String> selectedPackages = new HashSet<>();
    private final List<AppEntry> allApps = new ArrayList<>();
    private final List<AppEntry> filteredApps = new ArrayList<>();
    private boolean showSystem = false;
    private String searchQuery = "";
    private TextView statusText;
    private AppAdapter adapter;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        try {
            //noinspection deprecation
            prefs = getSharedPreferences(PREFS_NAME, Context.MODE_WORLD_READABLE);
        } catch (SecurityException e) {
            prefs = null;
        }

        if (prefs != null) {
            Set<String> saved = prefs.getStringSet(KEY_PACKAGES, null);
            if (saved != null) {
                selectedPackages.addAll(saved);
            }
        }

        setContentView(buildUi());

        if (prefs == null) {
            statusText.setText("Module not active in LSPosed yet! Enable AppRetentionOS4 in LSPosed (scope: System Framework + PowerKeeper), then reopen.");
            statusText.setTextColor(Color.parseColor("#FF8A80"));
            Toast.makeText(this, "Enable module in LSPosed first", Toast.LENGTH_LONG).show();
        }

        loadAppsAsync();
    }

    private View buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(Color.parseColor("#121212"));
        int pad = dp(14);
        root.setPadding(pad, dp(42), pad, dp(10));

        // Header
        TextView title = new TextView(this);
        title.setText("AppRetentionOS4");
        title.setTextColor(Color.WHITE);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 22);
        title.setTypeface(null, Typeface.BOLD);
        root.addView(title);

        statusText = new TextView(this);
        statusText.setText("Loading apps...");
        statusText.setTextColor(Color.parseColor("#B0BEC5"));
        statusText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        statusText.setPadding(0, dp(4), 0, dp(10));
        root.addView(statusText);

        // Search box
        EditText search = new EditText(this);
        search.setHint("Search app or package...");
        search.setHintTextColor(Color.parseColor("#78909C"));
        search.setTextColor(Color.WHITE);
        search.setSingleLine(true);
        search.setBackgroundColor(Color.parseColor("#1E1E1E"));
        search.setPadding(dp(12), dp(10), dp(12), dp(10));
        search.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {
                searchQuery = s.toString().trim().toLowerCase();
                applyFilter();
            }
            @Override public void afterTextChanged(Editable s) {}
        });
        root.addView(search);

        // Toggle system apps
        CheckBox sysToggle = new CheckBox(this);
        sysToggle.setText("Show system apps");
        sysToggle.setTextColor(Color.parseColor("#CFD8DC"));
        sysToggle.setPadding(0, dp(6), 0, dp(6));
        sysToggle.setOnCheckedChangeListener(new android.widget.CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(android.widget.CompoundButton buttonView, boolean isChecked) {
                showSystem = isChecked;
                applyFilter();
            }
        });
        root.addView(sysToggle);

        // App list
        ListView listView = new ListView(this);
        listView.setDividerHeight(1);
        adapter = new AppAdapter();
        listView.setAdapter(adapter);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f);
        root.addView(listView, lp);

        listView.setOnItemClickListener(new android.widget.AdapterView.OnItemClickListener() {
            @Override
            public void onItemClick(android.widget.AdapterView<?> parent, View view, int position, long id) {
                AppEntry entry = filteredApps.get(position);
                toggleEntry(entry);
            }
        });

        return root;
    }

    private void loadAppsAsync() {
        new Thread(new Runnable() {
            @Override
            public void run() {
                PackageManager pm = getPackageManager();
                List<ApplicationInfo> apps = pm.getInstalledApplications(PackageManager.GET_META_DATA);
                final List<AppEntry> loaded = new ArrayList<>(apps.size());
                String myPkg = getPackageName();
                for (ApplicationInfo ai : apps) {
                    if (myPkg.equals(ai.packageName)) continue;
                    AppEntry e = new AppEntry();
                    e.packageName = ai.packageName;
                    CharSequence lbl = pm.getApplicationLabel(ai);
                    e.label = lbl != null ? lbl.toString() : ai.packageName;
                    e.icon = pm.getApplicationIcon(ai);
                    e.isSystem = (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
                    e.selected = selectedPackages.contains(ai.packageName);
                    loaded.add(e);
                }
                Collections.sort(loaded, new Comparator<AppEntry>() {
                    @Override
                    public int compare(AppEntry a, AppEntry b) {
                        if (a.selected != b.selected) return a.selected ? -1 : 1;
                        return a.label.compareToIgnoreCase(b.label);
                    }
                });
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        allApps.clear();
                        allApps.addAll(loaded);
                        applyFilter();
                    }
                });
            }
        }).start();
    }

    private void applyFilter() {
        filteredApps.clear();
        for (AppEntry e : allApps) {
            if (!showSystem && e.isSystem && !e.selected) continue;
            if (!searchQuery.isEmpty()) {
                boolean matchLabel = e.label.toLowerCase().contains(searchQuery);
                boolean matchPkg = e.packageName.toLowerCase().contains(searchQuery);
                if (!matchLabel && !matchPkg) continue;
            }
            filteredApps.add(e);
        }
        adapter.notifyDataSetChanged();
        updateStatus();
    }

    private void toggleEntry(AppEntry entry) {
        if (prefs == null) {
            Toast.makeText(this, "Enable AppRetentionOS4 in LSPosed first", Toast.LENGTH_SHORT).show();
            return;
        }
        entry.selected = !entry.selected;
        if (entry.selected) {
            selectedPackages.add(entry.packageName);
        } else {
            selectedPackages.remove(entry.packageName);
        }
        // Always pass a fresh Set instance so SharedPreferences detects the change.
        prefs.edit().putStringSet(KEY_PACKAGES, new HashSet<>(selectedPackages)).apply();
        adapter.notifyDataSetChanged();
        updateStatus();
    }

    private void updateStatus() {
        if (prefs == null) return;
        statusText.setText("Protected apps: " + selectedPackages.size()
                + " (takes effect within ~2s, no reboot needed). Unselected apps are bypassed.");
    }

    private int dp(int value) {
        return (int) TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, value, getResources().getDisplayMetrics());
    }

    private class AppAdapter extends BaseAdapter {
        @Override public int getCount() { return filteredApps.size(); }
        @Override public Object getItem(int position) { return filteredApps.get(position); }
        @Override public long getItemId(int position) { return position; }

        @Override
        public View getView(int position, View convertView, ViewGroup parent) {
            LinearLayout row;
            ImageView icon;
            TextView label;
            TextView pkg;
            CheckBox cb;

            if (convertView == null) {
                row = new LinearLayout(MainActivity.this);
                row.setOrientation(LinearLayout.HORIZONTAL);
                row.setGravity(Gravity.CENTER_VERTICAL);
                row.setPadding(dp(6), dp(10), dp(6), dp(10));

                icon = new ImageView(MainActivity.this);
                LinearLayout.LayoutParams ilp = new LinearLayout.LayoutParams(dp(40), dp(40));
                ilp.rightMargin = dp(12);
                row.addView(icon, ilp);

                LinearLayout texts = new LinearLayout(MainActivity.this);
                texts.setOrientation(LinearLayout.VERTICAL);
                label = new TextView(MainActivity.this);
                label.setTextColor(Color.WHITE);
                label.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
                pkg = new TextView(MainActivity.this);
                pkg.setTextColor(Color.parseColor("#90A4AE"));
                pkg.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
                texts.addView(label);
                texts.addView(pkg);
                row.addView(texts, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

                cb = new CheckBox(MainActivity.this);
                cb.setFocusable(false);
                cb.setClickable(false);
                row.addView(cb);

                row.setTag(new View[]{icon, label, pkg, cb});
            } else {
                row = (LinearLayout) convertView;
                View[] holder = (View[]) row.getTag();
                icon = (ImageView) holder[0];
                label = (TextView) holder[1];
                pkg = (TextView) holder[2];
                cb = (CheckBox) holder[3];
            }

            AppEntry e = filteredApps.get(position);
            icon.setImageDrawable(e.icon);
            label.setText(e.label);
            pkg.setText(e.packageName);
            cb.setChecked(e.selected);
            row.setBackgroundColor(e.selected ? Color.parseColor("#1B2E1E") : Color.TRANSPARENT);
            return row;
        }
    }
}
