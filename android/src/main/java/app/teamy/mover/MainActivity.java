package app.teamy.mover;

import android.animation.ValueAnimator;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.PendingIntent;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.IntentSender;
import android.content.pm.PackageInstaller;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.DocumentsContract;
import android.provider.MediaStore;
import android.provider.Settings;
import android.text.Editable;
import android.text.InputType;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.text.style.ForegroundColorSpan;
import android.text.style.StyleSpan;
import android.view.Gravity;
import android.view.View;
import android.view.WindowInsets;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ConnectException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.net.ssl.SSLException;
import org.json.JSONArray;
import org.json.JSONObject;

public final class MainActivity extends Activity {
    private static final int BG = 0xff10151d;
    private static final int PANEL = 0xff1b2531;
    private static final int CARD = 0xff223040;
    private static final int BAR = 0xff151d28;
    private static final int DIVIDER = 0xff2b3b4e;
    private static final int FG = 0xffedf4fc;
    private static final int MUTED = 0xffa4b5ca;
    private static final int TEAL = 0xff70e7cf;
    private static final int GREEN = 0xff86efac;
    private static final int AMBER = 0xfffcd34d;
    private static final int RED = 0xffffa9b2;

    private static final int REQ_PICK_FILES = 1001;
    private static final int REQ_PICK_FOLDER = 1002;
    private static final int REQ_PICK_BACKUP_FOLDER = 1003;
    private static final int REQ_MEDIA_PERMS = 1004;
    private static final int REQ_TRASH_MEDIA = 1005;
    private static final int REQ_UNKNOWN_SOURCES = 1006;

    private static final String ACTION_INSTALL_RESULT = "app.teamy.mover.INSTALL_RESULT";

    private enum Tab { CONNECT, PHONE, DESKTOP, CLIPBOARD, BACKUP }

    private static final class RecentDownload {
        final String name;
        final Uri uri;
        final String mimeType;
        final String displayLocation;
        final long size;
        final ApkVersionInfo apkVersion;

        RecentDownload(
                String name,
                Uri uri,
                String mimeType,
                String displayLocation,
                long size,
                ApkVersionInfo apkVersion) {
            this.name = name;
            this.uri = uri;
            this.mimeType = mimeType;
            this.displayLocation = displayLocation;
            this.size = size;
            this.apkVersion = apkVersion;
        }
    }

    private static final class BackupEntry {
        final LocalDocuments.BackupCandidate candidate;
        MediaPayloadHash.HashBundle hashes;
        String status = "pending";
        String existingPath = "";
        boolean vanishedUnrecorded;
        String lastKnownPath = "";
        String tombstoneId = "";
        String tombstoneReason = "";
        String tombstoneBy = "";

        BackupEntry(LocalDocuments.BackupCandidate candidate) {
            this.candidate = candidate;
        }
    }

    private final ExecutorService browseExec = Executors.newSingleThreadExecutor();
    private final ExecutorService transferExec = Executors.newSingleThreadExecutor();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final AutoConnectState autoConnectState = new AutoConnectState();
    private final List<LocalDocuments.LocalItem> pendingUploads = new ArrayList<>();
    private final List<RecentDownload> recentDownloads = new ArrayList<>();
    private final List<String> transferLog = new ArrayList<>();
    private final List<String> localDocStack = new ArrayList<>();
    private final List<String> localLabelStack = new ArrayList<>();

    private Uri pendingApkInstallUri;
    private String pendingApkInstallName;

    private ConnectionStore connections;
    private BackupHashCache hashCache;
    private MoverApi api;
    private JSONObject serverInfo;
    private String address = "";
    private Tab activeTab = Tab.CONNECT;

    // Auto-connect startup screen state
    private MoverApi pendingAutoConnectClient;
    private Runnable pendingRetryRunnable;
    private WavingDotGridView wavingDotGridView;
    private TextView connectingStatusView;
    private TextView connectingDetailView;
    private boolean activityResumed;

    // Photo backup state
    private String backupSourceMode = "camera-roll";
    private Uri backupTreeUri;
    private List<BackupEntry> backupEntries = new ArrayList<>();
    private List<BackupEntry> pendingTrashEntries = new ArrayList<>();
    private String backupSummary = "Tap 'Scan & Check' to verify phone photos against desktop.";
    private boolean pendingScanAfterPermission;

    // Local phone folder state
    private Uri localTreeUri;
    private List<LocalDocuments.LocalItem> localEntries = new ArrayList<>();
    private String localStatus = "";

    // Remote desktop browser state
    private String remoteRootId = "inbox";
    private String remotePath = "";
    private List<RemoteEntry> remoteEntries = new ArrayList<>();
    private RemoteEntry.SortMode remoteSortMode = RemoteEntry.SortMode.NEWEST;
    private String remoteStatus = "";
    private boolean remoteLoading;

    // Intentionally shared clipboard state
    private JSONArray clipboardItems = new JSONArray();
    private String clipboardStatus = "";
    private boolean clipboardLoading;

    // Live transfer bar state
    private boolean transferBusy;
    private AtomicBoolean transferCancel = new AtomicBoolean(false);
    private String transferHeadline = "";
    private String transferDetail = "";
    private int transferPercent = -1;
    private LinearLayout transferBarContainer;
    private TextView transferTitleView;
    private TextView transferDetailView;
    private ProgressBar transferProgressBar;
    private Button transferCancelButton;

    private LinearLayout rootView;
    private int generation;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().setStatusBarColor(BG);
        getWindow().setNavigationBarColor(BG);
        connections = new ConnectionStore(this);
        hashCache = new BackupHashCache(this);
        address = connections.address();
        backupSourceMode = connections.backupSourceMode();
        restoreBackupTree();
        restoreLocalTree();
        ingestShareIntent(getIntent());

        String savedToken = connections.token(address);
        if (!address.isEmpty() && !savedToken.isEmpty()) {
            autoConnect(address, savedToken);
        } else {
            activeTab = Tab.CONNECT;
            render();
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        activityResumed = true;
        if (autoConnectState.isActive() && api == null) {
            if (wavingDotGridView != null) {
                wavingDotGridView.startAnimation();
            }
            if (autoConnectState.phase() == AutoConnectState.Phase.WAITING_RETRY
                    && pendingAutoConnectClient != null) {
                clearPendingRetry();
                final int gen = autoConnectState.generation();
                if (autoConnectState.beginNextAttempt(gen)) {
                    updateConnectingScreenViews();
                    runAutoConnectAttempt(gen, pendingAutoConnectClient);
                }
            }
        }
    }

    @Override
    protected void onPause() {
        activityResumed = false;
        stopConnectingAnimation();
        clearPendingRetry();
        super.onPause();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        if (handleInstallResultIntent(intent)) {
            return;
        }
        if (ingestShareIntent(intent)) {
            if (api != null) {
                activeTab = Tab.PHONE;
                render();
            } else if (autoConnectState.isActive()) {
                updateConnectingScreenViews();
            } else {
                render();
            }
        }
    }

    @Override
    public void onConfigurationChanged(Configuration newConfig) {
        super.onConfigurationChanged(newConfig);
        if (autoConnectState.isActive() && api == null) {
            renderConnectingScreen();
        } else {
            render();
        }
    }

    @Override
    protected void onDestroy() {
        generation++;
        cancelAutoConnect();
        transferCancel.set(true);
        browseExec.shutdownNow();
        transferExec.shutdownNow();
        if (hashCache != null) {
            hashCache.close();
        }
        super.onDestroy();
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        if (activeTab == Tab.CONNECT && api != null) {
            activeTab = Tab.DESKTOP;
            render();
            return;
        }
        if (activeTab == Tab.DESKTOP && !remotePath.isEmpty()) {
            navigateRemoteUp();
            return;
        }
        if (activeTab == Tab.PHONE && localDocStack.size() > 1) {
            localDocStack.remove(localDocStack.size() - 1);
            localLabelStack.remove(localLabelStack.size() - 1);
            loadLocalFolder();
            return;
        }
        super.onBackPressed();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_UNKNOWN_SOURCES) {
            Uri apkUri = pendingApkInstallUri;
            String apkName = pendingApkInstallName;
            pendingApkInstallUri = null;
            pendingApkInstallName = null;
            if (apkUri != null && (Build.VERSION.SDK_INT < 26 || getPackageManager().canRequestPackageInstalls())) {
                installApkFromUri(apkUri, apkName == null ? "update.apk" : apkName);
            } else if (apkUri != null) {
                toast("Enable 'Install unknown apps' for Teamy Mover to install APKs.");
            }
            return;
        }
        if (resultCode != RESULT_OK || data == null) return;
        if (requestCode == REQ_PICK_FILES) {
            int added = 0;
            ClipData clip = data.getClipData();
            if (clip != null) {
                for (int i = 0; i < clip.getItemCount(); i++) {
                    Uri uri = clip.getItemAt(i).getUri();
                    if (uri != null) {
                        pendingUploads.add(LocalDocuments.inspectUri(getContentResolver(), uri));
                        added++;
                    }
                }
            } else if (data.getData() != null) {
                pendingUploads.add(LocalDocuments.inspectUri(getContentResolver(), data.getData()));
                added++;
            }
            if (added > 0) {
                toast("Queued " + added + " file" + (added == 1 ? "" : "s") + " to push.");
                render();
            }
        } else if (requestCode == REQ_PICK_FOLDER) {
            Uri tree = data.getData();
            if (tree != null) {
                int takeFlags = data.getFlags() & Intent.FLAG_GRANT_READ_URI_PERMISSION;
                try {
                    getContentResolver().takePersistableUriPermission(tree,
                            takeFlags == 0 ? Intent.FLAG_GRANT_READ_URI_PERMISSION : takeFlags);
                } catch (SecurityException ignored) {
                    // Use session grant if provider declines persistable permission.
                }
                connections.saveLocalTreeUri(tree.toString());
                openLocalTree(tree);
            }
        } else if (requestCode == REQ_PICK_BACKUP_FOLDER) {
            Uri tree = data.getData();
            if (tree != null) {
                int takeFlags = data.getFlags()
                        & (Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
                try {
                    getContentResolver().takePersistableUriPermission(tree,
                            takeFlags == 0 ? Intent.FLAG_GRANT_READ_URI_PERMISSION : takeFlags);
                } catch (SecurityException ignored) {
                    // Use session grant if provider declines persistable permission.
                }
                backupTreeUri = tree;
                connections.saveBackupTreeUri(tree.toString());
                backupSourceMode = "saf-folder";
                connections.saveBackupSourceMode(backupSourceMode);
                toast("Backup folder selected.");
                render();
                startBackupScan();
            }
        } else if (requestCode == REQ_TRASH_MEDIA) {
            if (!pendingTrashEntries.isEmpty()) {
                int count = pendingTrashEntries.size();
                for (BackupEntry entry : pendingTrashEntries) {
                    entry.status = "trashed";
                }
                pendingTrashEntries.clear();
                toast("Moved " + count + " item" + (count == 1 ? "" : "s") + " to Android Trash.");
                render();
            }
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_MEDIA_PERMS) {
            boolean granted = false;
            if (grantResults != null) {
                for (int r : grantResults) {
                    if (r == PackageManager.PERMISSION_GRANTED) {
                        granted = true;
                        break;
                    }
                }
            }
            if (granted && pendingScanAfterPermission) {
                pendingScanAfterPermission = false;
                startBackupScan();
            } else {
                pendingScanAfterPermission = false;
                toast("Media permission denied. You can also use 'Folder (SAF)' without broad permissions.");
            }
        }
    }

    private boolean ingestShareIntent(Intent intent) {
        if (intent == null) return false;
        String action = intent.getAction();
        int added = 0;
        if (Intent.ACTION_SEND.equals(action)) {
            Uri uri = getParcelableExtraUri(intent, Intent.EXTRA_STREAM);
            if (uri != null) {
                pendingUploads.add(LocalDocuments.inspectUri(getContentResolver(), uri));
                added++;
            }
        } else if (Intent.ACTION_SEND_MULTIPLE.equals(action)) {
            List<Uri> uris = getParcelableExtraUris(intent, Intent.EXTRA_STREAM);
            if (uris != null) {
                for (Uri uri : uris) {
                    if (uri != null) {
                        pendingUploads.add(LocalDocuments.inspectUri(getContentResolver(), uri));
                        added++;
                    }
                }
            }
        }
        if (added > 0) {
            toast("Received " + added + " shared file" + (added == 1 ? "" : "s") + " for Desktop Inbox.");
            return true;
        }
        return false;
    }

    @SuppressWarnings("deprecation")
    private static Intent getParcelableExtraIntent(Intent intent, String key) {
        if (Build.VERSION.SDK_INT >= 33) {
            return intent.getParcelableExtra(key, Intent.class);
        }
        return intent.getParcelableExtra(key);
    }

    @SuppressWarnings("deprecation")
    private static Uri getParcelableExtraUri(Intent intent, String key) {
        if (Build.VERSION.SDK_INT >= 33) {
            return intent.getParcelableExtra(key, Uri.class);
        }
        return intent.getParcelableExtra(key);
    }

    @SuppressWarnings("deprecation")
    private static List<Uri> getParcelableExtraUris(Intent intent, String key) {
        if (Build.VERSION.SDK_INT >= 33) {
            return intent.getParcelableArrayListExtra(key, Uri.class);
        }
        return intent.getParcelableArrayListExtra(key);
    }

    private void restoreBackupTree() {
        String raw = connections.backupTreeUri();
        if (raw == null || raw.isEmpty()) return;
        try {
            backupTreeUri = Uri.parse(raw);
        } catch (Exception ignored) {
            connections.saveBackupTreeUri("");
        }
    }

    private void restoreLocalTree() {
        String raw = connections.localTreeUri();
        if (raw == null || raw.isEmpty()) return;
        try {
            Uri tree = Uri.parse(raw);
            openLocalTree(tree);
        } catch (Exception ignored) {
            connections.saveLocalTreeUri("");
        }
    }

    private void openLocalTree(Uri tree) {
        localTreeUri = tree;
        localDocStack.clear();
        localLabelStack.clear();
        try {
            String rootDocId = LocalDocuments.treeRootDocumentId(tree);
            localDocStack.add(rootDocId);
            localLabelStack.add(extractFolderLabel(rootDocId));
            loadLocalFolder();
        } catch (Exception ex) {
            localTreeUri = null;
            localEntries = new ArrayList<>();
            localStatus = "Could not open phone folder: " + ex.getMessage();
            render();
        }
    }

    private static String extractFolderLabel(String docId) {
        if (docId == null || docId.isEmpty()) return "Phone folder";
        int colon = docId.indexOf(':');
        String tail = colon >= 0 ? docId.substring(colon + 1) : docId;
        return tail.isEmpty() ? "Internal storage" : tail;
    }

    private void loadLocalFolder() {
        if (localTreeUri == null || localDocStack.isEmpty()) return;
        final Uri tree = localTreeUri;
        final String parentDoc = localDocStack.get(localDocStack.size() - 1);
        localStatus = "Loading phone folder…";
        render();
        browseExec.execute(() -> {
            try {
                List<LocalDocuments.LocalItem> listed =
                        LocalDocuments.listTreeChildren(this, getContentResolver(), tree, parentDoc);
                runOnUiThread(() -> {
                    localEntries = listed;
                    localStatus = listed.size() + " item" + (listed.size() == 1 ? "" : "s");
                    render();
                });
            } catch (Exception ex) {
                runOnUiThread(() -> {
                    localEntries = new ArrayList<>();
                    localStatus = "Phone folder unavailable: " + ex.getMessage();
                    render();
                });
            }
        });
    }

    private void autoConnect(String origin, String token) {
        final MoverApi candidate;
        try {
            candidate = new MoverApi(origin, token);
        } catch (IllegalArgumentException ex) {
            cancelAutoConnect();
            activeTab = Tab.CONNECT;
            renderWithConnectMessage(ex.getMessage());
            return;
        }
        clearPendingRetry();
        pendingAutoConnectClient = candidate;
        final int gen = autoConnectState.begin();
        renderConnectingScreen();
        runAutoConnectAttempt(gen, candidate);
    }

    private void runAutoConnectAttempt(final int gen, final MoverApi candidate) {
        browseExec.execute(() -> {
            try {
                JSONObject info = candidate.info(5000, 8000);
                runOnUiThread(() -> {
                    if (!autoConnectState.onConnected(gen)) return;
                    clearPendingRetry();
                    pendingAutoConnectClient = null;
                    stopConnectingAnimation();
                    wavingDotGridView = null;
                    connectingStatusView = null;
                    connectingDetailView = null;
                    api = candidate;
                    serverInfo = info;
                    selectDefaultRemoteRoot();
                    activeTab = pendingUploads.isEmpty() ? Tab.DESKTOP : Tab.PHONE;
                    render();
                    animateTransitionIntoLiveUi();
                    loadRemoteFolder();
                    loadClipboardItems(false);
                });
            } catch (Exception ex) {
                runOnUiThread(() -> {
                    AutoConnectState.RetryDecision decision = autoConnectState.onAttemptFailed(gen, ex);
                    if (decision.ignored) return;
                    if (decision.authRejected) {
                        clearPendingRetry();
                        pendingAutoConnectClient = null;
                        stopConnectingAnimation();
                        wavingDotGridView = null;
                        connectingStatusView = null;
                        connectingDetailView = null;
                        activeTab = Tab.CONNECT;
                        renderWithConnectMessage(decision.message);
                        return;
                    }
                    updateConnectingScreenViews();
                    if (activityResumed) {
                        scheduleAutoConnectRetry(gen, candidate, decision.delayMs);
                    }
                });
            }
        });
    }

    private void scheduleAutoConnectRetry(final int gen, final MoverApi candidate, long delayMs) {
        clearPendingRetry();
        pendingRetryRunnable = () -> {
            pendingRetryRunnable = null;
            if (!activityResumed) return;
            if (!autoConnectState.beginNextAttempt(gen)) return;
            updateConnectingScreenViews();
            runAutoConnectAttempt(gen, candidate);
        };
        mainHandler.postDelayed(pendingRetryRunnable, delayMs);
    }

    private void clearPendingRetry() {
        if (pendingRetryRunnable != null) {
            mainHandler.removeCallbacks(pendingRetryRunnable);
            pendingRetryRunnable = null;
        }
    }

    private void cancelAutoConnect() {
        clearPendingRetry();
        autoConnectState.cancel();
        pendingAutoConnectClient = null;
        stopConnectingAnimation();
        wavingDotGridView = null;
        connectingStatusView = null;
        connectingDetailView = null;
    }

    private void stopConnectingAnimation() {
        if (wavingDotGridView != null) {
            wavingDotGridView.stopAnimation();
        }
    }

    private void animateTransitionIntoLiveUi() {
        if (rootView == null) return;
        if (Build.VERSION.SDK_INT >= 26 && !ValueAnimator.areAnimatorsEnabled()) {
            return;
        }
        rootView.setAlpha(0f);
        rootView.animate().alpha(1f).setDuration(180L).start();
    }

    private void renderConnectingScreen() {
        stopConnectingAnimation();

        FrameLayout frame = new FrameLayout(this);
        frame.setBackgroundColor(BG);

        WavingDotGridView grid = new WavingDotGridView(this);
        wavingDotGridView = grid;
        frame.addView(grid, new FrameLayout.LayoutParams(-1, -1));

        LinearLayout overlay = column();
        overlay.setGravity(Gravity.CENTER_HORIZONTAL);
        overlay.setOnApplyWindowInsetsListener((view, insets) -> {
            if (Build.VERSION.SDK_INT >= 30) {
                android.graphics.Insets sys = insets.getInsets(
                        WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                view.setPadding(sys.left, sys.top, sys.right, sys.bottom);
            }
            return insets;
        });
        if (Build.VERSION.SDK_INT < 30) overlay.setFitsSystemWindows(true);

        overlay.addView(new View(this), new LinearLayout.LayoutParams(-1, 0, 1.0f));

        LinearLayout center = column();
        center.setGravity(Gravity.CENTER_HORIZONTAL);
        center.setPadding(dp(28), 0, dp(28), 0);

        ImageView iconView = new ImageView(this);
        int iconRes = getResources().getIdentifier("ic_launcher", "mipmap", getPackageName());
        if (iconRes != 0) {
            iconView.setImageResource(iconRes);
        } else {
            Drawable appIcon = getApplicationInfo().loadIcon(getPackageManager());
            if (appIcon != null) iconView.setImageDrawable(appIcon);
        }
        iconView.setScaleType(ImageView.ScaleType.FIT_CENTER);
        iconView.setContentDescription("Teamy Mover");
        LinearLayout.LayoutParams iconLp = new LinearLayout.LayoutParams(dp(88), dp(88));
        iconLp.bottomMargin = dp(16);
        center.addView(iconView, iconLp);

        TextView titleView = label("Teamy Mover", 19, FG);
        titleView.setTypeface(null, Typeface.BOLD);
        titleView.setGravity(Gravity.CENTER_HORIZONTAL);
        titleView.setPadding(0, 0, 0, 0);
        LinearLayout.LayoutParams titleLp = new LinearLayout.LayoutParams(-2, -2);
        titleLp.bottomMargin = dp(20);
        center.addView(titleView, titleLp);

        LinearLayout statusRow = row();
        statusRow.setGravity(Gravity.CENTER);
        ProgressBar spinner = new ProgressBar(this, null, android.R.attr.progressBarStyleSmall);
        spinner.setIndeterminate(true);
        spinner.setIndeterminateTintList(ColorStateList.valueOf(TEAL));
        LinearLayout.LayoutParams spinLp = new LinearLayout.LayoutParams(dp(20), dp(20));
        spinLp.rightMargin = dp(10);
        statusRow.addView(spinner, spinLp);

        connectingStatusView = label("", 14, TEAL);
        connectingStatusView.setPadding(0, 0, 0, 0);
        statusRow.addView(connectingStatusView);
        center.addView(statusRow);

        connectingDetailView = label("", 12, MUTED);
        connectingDetailView.setGravity(Gravity.CENTER_HORIZONTAL);
        connectingDetailView.setPadding(0, dp(10), 0, 0);
        center.addView(connectingDetailView);

        overlay.addView(center, new LinearLayout.LayoutParams(-1, -2));
        overlay.addView(new View(this), new LinearLayout.LayoutParams(-1, 0, 1.15f));

        Button changeServerBtn = quietPillButton("Change server", () -> {
            cancelAutoConnect();
            activeTab = Tab.CONNECT;
            render();
        });
        LinearLayout.LayoutParams btnLp = new LinearLayout.LayoutParams(-2, dp(44));
        btnLp.bottomMargin = dp(20);
        overlay.addView(changeServerBtn, btnLp);

        frame.addView(overlay, new FrameLayout.LayoutParams(-1, -1));
        rootView = null;
        transferBarContainer = null;
        updateConnectingScreenViews();
        setContentView(frame);
        grid.startAnimation();
    }

    private void updateConnectingScreenViews() {
        if (connectingStatusView != null) {
            connectingStatusView.setText(autoConnectState.headline());
        }
        if (connectingDetailView != null) {
            String detail = autoConnectState.quietDetail(pendingUploads.size());
            connectingDetailView.setText(detail);
            connectingDetailView.setVisibility(detail.isEmpty() ? View.GONE : View.VISIBLE);
        }
    }

    private Button quietPillButton(String text, Runnable click) {
        Button b = new Button(this, null, android.R.attr.borderlessButtonStyle);
        b.setText(text);
        b.setAllCaps(false);
        b.setTextSize(13);
        b.setTextColor(MUTED);
        b.setPadding(dp(22), 0, dp(22), 0);
        b.setMinHeight(dp(44));
        b.setMinimumHeight(dp(44));
        GradientDrawable pill = new GradientDrawable();
        pill.setColor(0xcc151d28);
        pill.setStroke(dp(1), DIVIDER);
        pill.setCornerRadius(dp(22));
        GradientDrawable mask = new GradientDrawable();
        mask.setColor(0xffffffff);
        mask.setCornerRadius(dp(22));
        b.setBackground(new RippleDrawable(ColorStateList.valueOf(0x3370e7cf), pill, mask));
        b.setOnClickListener(v -> click.run());
        return b;
    }

    private void selectDefaultRemoteRoot() {
        remoteRootId = "inbox";
        remotePath = "";
        if (serverInfo != null) {
            JSONArray roots = serverInfo.optJSONArray("roots");
            if (roots != null && roots.length() > 0) {
                JSONObject first = roots.optJSONObject(0);
                if (first != null && !first.optString("id").isEmpty()) {
                    remoteRootId = first.optString("id");
                }
            }
        }
    }

    private boolean isSplitView() {
        return api != null && (activeTab == Tab.PHONE || activeTab == Tab.DESKTOP)
                && getResources().getConfiguration().screenWidthDp >= 640;
    }

    private void render() {
        renderWithConnectMessage("");
    }

    private void renderWithConnectMessage(String connectError) {
        stopConnectingAnimation();
        wavingDotGridView = null;
        connectingStatusView = null;
        connectingDetailView = null;

        rootView = new LinearLayout(this);
        rootView.setOrientation(LinearLayout.VERTICAL);
        rootView.setBackgroundColor(BG);
        rootView.setOnApplyWindowInsetsListener((view, insets) -> {
            if (Build.VERSION.SDK_INT >= 30) {
                android.graphics.Insets sys = insets.getInsets(
                        WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
                view.setPadding(sys.left, sys.top, sys.right, sys.bottom);
            }
            return insets;
        });
        if (Build.VERSION.SDK_INT < 30) rootView.setFitsSystemWindows(true);

        // Top app header bar
        rootView.addView(buildTopBar(), new LinearLayout.LayoutParams(-1, -2));

        // Live transfer bar (always visible during active transfer)
        transferBarContainer = buildTransferBar();
        rootView.addView(transferBarContainer, new LinearLayout.LayoutParams(-1, -2));
        updateTransferBarViews();

        // Main content area
        LinearLayout contentHost = new LinearLayout(this);
        contentHost.setOrientation(LinearLayout.HORIZONTAL);
        rootView.addView(contentHost, new LinearLayout.LayoutParams(-1, 0, 1));

        if (activeTab == Tab.CONNECT || api == null) {
            ScrollView scroll = new ScrollView(this);
            scroll.addView(buildConnectPane(connectError));
            contentHost.addView(scroll, new LinearLayout.LayoutParams(-1, -1));
        } else if (isSplitView()) {
            // FileZilla-style side-by-side split view on wide/landscape screens
            LinearLayout left = buildPhonePane();
            contentHost.addView(left, new LinearLayout.LayoutParams(0, -1, 1));
            View divider = new View(this);
            divider.setBackgroundColor(DIVIDER);
            contentHost.addView(divider, new LinearLayout.LayoutParams(dp(1), -1));
            LinearLayout right = buildDesktopPane();
            contentHost.addView(right, new LinearLayout.LayoutParams(0, -1, 1));
        } else if (activeTab == Tab.CLIPBOARD) {
            contentHost.addView(buildClipboardPane(), new LinearLayout.LayoutParams(-1, -1));
        } else if (activeTab == Tab.BACKUP) {
            contentHost.addView(buildBackupPane(), new LinearLayout.LayoutParams(-1, -1));
        } else if (activeTab == Tab.PHONE) {
            contentHost.addView(buildPhonePane(), new LinearLayout.LayoutParams(-1, -1));
        } else {
            contentHost.addView(buildDesktopPane(), new LinearLayout.LayoutParams(-1, -1));
        }

        // Thumb-friendly bottom bar (Relay-inspired bottom navigation)
        rootView.addView(buildBottomBar(), new LinearLayout.LayoutParams(-1, -2));
        setContentView(rootView);
    }

    private LinearLayout buildTopBar() {
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.setBackgroundColor(BAR);
        bar.setPadding(dp(14), dp(10), dp(14), dp(10));

        LinearLayout titles = column();
        String title = serverInfo != null ? serverInfo.optString("title", "Teamy Mover") : "Teamy Mover";
        TextView heading = label(title, 18, TEAL);
        heading.setTypeface(null, Typeface.BOLD);
        heading.setPadding(0, 0, 0, 0);
        titles.addView(heading);

        String subtitle = api == null
                ? "Tailscale transfer · Not connected"
                : (isSplitView() ? "Split View · " : "Connected · ") + api.originString().replace("https://", "");
        TextView sub = label(subtitle, 12, MUTED);
        sub.setSingleLine(true);
        sub.setEllipsize(TextUtils.TruncateAt.END);
        sub.setPadding(0, dp(2), 0, 0);
        titles.addView(sub);
        bar.addView(titles, new LinearLayout.LayoutParams(0, -2, 1));

        if (!pendingUploads.isEmpty()) {
            TextView badge = label(pendingUploads.size() + " queued", 12, BG);
            badge.setBackgroundColor(TEAL);
            badge.setTypeface(null, Typeface.BOLD);
            badge.setPadding(dp(8), dp(4), dp(8), dp(4));
            bar.addView(badge);
        }
        return bar;
    }

    private LinearLayout buildTransferBar() {
        LinearLayout box = column();
        box.setBackgroundColor(CARD);
        box.setPadding(dp(14), dp(8), dp(14), dp(8));

        LinearLayout topRow = row();
        transferTitleView = label("", 13, TEAL);
        transferTitleView.setTypeface(null, Typeface.BOLD);
        transferTitleView.setPadding(0, 0, 0, 0);
        topRow.addView(transferTitleView, new LinearLayout.LayoutParams(0, -2, 1));

        transferCancelButton = compactButton("Cancel", () -> {
            transferCancel.set(true);
            toast("Cancelling transfer…");
        });
        transferCancelButton.setTextColor(RED);
        topRow.addView(transferCancelButton);
        box.addView(topRow);

        transferProgressBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        transferProgressBar.setMax(100);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, dp(10));
        lp.topMargin = dp(4);
        lp.bottomMargin = dp(4);
        box.addView(transferProgressBar, lp);

        transferDetailView = label("", 12, MUTED);
        transferDetailView.setPadding(0, 0, 0, 0);
        box.addView(transferDetailView);
        return box;
    }

    private void updateTransferBarViews() {
        if (transferBarContainer == null) return;
        if (!transferBusy) {
            transferBarContainer.setVisibility(View.GONE);
            return;
        }
        transferBarContainer.setVisibility(View.VISIBLE);
        transferTitleView.setText(transferHeadline);
        transferDetailView.setText(transferDetail);
        if (transferPercent < 0) {
            transferProgressBar.setIndeterminate(true);
        } else {
            transferProgressBar.setIndeterminate(false);
            transferProgressBar.setProgress(Math.max(0, Math.min(100, transferPercent)));
        }
    }

    private LinearLayout buildBottomBar() {
        LinearLayout wrap = column();
        View topLine = new View(this);
        topLine.setBackgroundColor(DIVIDER);
        wrap.addView(topLine, new LinearLayout.LayoutParams(-1, dp(1)));

        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setBackgroundColor(BAR);
        bar.setPadding(dp(6), dp(4), dp(6), dp(4));

        String phoneTitle = pendingUploads.isEmpty() ? "Phone" : "Phone (" + pendingUploads.size() + ")";
        bar.addView(bottomNavButton(phoneTitle, activeTab == Tab.PHONE && !isSplitView(), api != null, () -> {
            activeTab = Tab.PHONE;
            render();
        }), new LinearLayout.LayoutParams(0, dp(48), 1));

        bar.addView(bottomNavButton(isSplitView() ? "Split" : "Desktop",
                activeTab == Tab.DESKTOP || isSplitView(), api != null, () -> {
            activeTab = Tab.DESKTOP;
            render();
            if (remoteEntries.isEmpty() && !remoteLoading) loadRemoteFolder();
        }), new LinearLayout.LayoutParams(0, dp(48), 1));

        String clipTitle = clipboardItems.length() > 0
                ? "Clip (" + clipboardItems.length() + ")"
                : "Clipboard";
        bar.addView(bottomNavButton(clipTitle, activeTab == Tab.CLIPBOARD, api != null, () -> {
            activeTab = Tab.CLIPBOARD;
            render();
            loadClipboardItems(true);
        }), new LinearLayout.LayoutParams(0, dp(48), 1));

        int tombCount = countBackupStatus("tombstoned");
        int missCount = countBackupStatus("missing");
        String backupTitle = tombCount > 0 ? "Backup (!" + tombCount + ")"
                : (missCount > 0 ? "Backup (" + missCount + ")" : "Backup");
        bar.addView(bottomNavButton(backupTitle, activeTab == Tab.BACKUP, api != null, () -> {
            activeTab = Tab.BACKUP;
            render();
        }), new LinearLayout.LayoutParams(0, dp(48), 1));

        bar.addView(bottomNavButton("Connect", activeTab == Tab.CONNECT, true, () -> {
            activeTab = Tab.CONNECT;
            render();
        }), new LinearLayout.LayoutParams(0, dp(48), 1));

        wrap.addView(bar, new LinearLayout.LayoutParams(-1, -2));
        return wrap;
    }

    private Button bottomNavButton(String text, boolean selected, boolean enabled, Runnable click) {
        Button b = new Button(this, null, android.R.attr.borderlessButtonStyle);
        b.setText(text);
        b.setAllCaps(false);
        b.setSingleLine(true);
        b.setEllipsize(TextUtils.TruncateAt.END);
        b.setTextSize(12);
        b.setPadding(dp(2), 0, dp(2), 0);
        b.setTypeface(null, selected ? Typeface.BOLD : Typeface.NORMAL);
        b.setTextColor(!enabled ? 0xff5a6a7d : (selected ? TEAL : FG));
        b.setEnabled(enabled);
        b.setBackground(new RippleDrawable(
                ColorStateList.valueOf(0x3370e7cf),
                selected ? new ColorDrawable(PANEL) : null,
                new ColorDrawable(0xffffffff)));
        b.setOnClickListener(v -> click.run());
        return b;
    }

    private LinearLayout buildConnectPane(String errorMessage) {
        LinearLayout form = column();
        form.setPadding(dp(16), dp(14), dp(16), dp(20));

        if (!pendingUploads.isEmpty()) {
            LinearLayout banner = card();
            banner.addView(label("Queued from Share Sheet (" + pendingUploads.size() + "):", 14, TEAL));
            for (LocalDocuments.LocalItem item : pendingUploads) {
                banner.addView(label("• " + item.name + " (" + MoverApi.formatBytes(item.size) + ")", 13, FG));
            }
            banner.addView(label("Connect below to push straight to your desktop inbox.", 12, MUTED));
            form.addView(banner, marginBottom(dp(12)));
        }

        form.addView(label("Tailscale HTTPS address", 14, FG));
        EditText serverInput = input("https://desktop.example.ts.net:8444", address,
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        form.addView(serverInput);

        form.addView(label("Transfer token (64 hex chars)", 14, FG));
        String savedToken = connections.token(address);
        EditText tokenInput = input("64-character token", savedToken,
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        if (Build.VERSION.SDK_INT >= 26) {
            tokenInput.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        }
        form.addView(tokenInput);

        CheckBox remember = new CheckBox(this);
        remember.setText("Remember token in Android Keystore");
        remember.setTextColor(FG);
        remember.setChecked(!savedToken.isEmpty());
        remember.setOnCheckedChangeListener((view, checked) -> {
            if (!checked) connections.forgetToken();
        });
        form.addView(remember);

        serverInput.addTextChangedListener(new TextWatcher() {
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            public void onTextChanged(CharSequence s, int start, int before, int count) {
                tokenInput.setText("");
                if (remember.isChecked()) {
                    remember.setOnCheckedChangeListener(null);
                    remember.setChecked(false);
                    remember.setOnCheckedChangeListener((view, checked) -> {
                        if (!checked) connections.forgetToken();
                    });
                }
            }
            public void afterTextChanged(Editable s) {}
        });

        TextView status = label(errorMessage, 13, RED);
        Button connectBtn = actionButton("Connect to Desktop", TEAL, BG, () -> {});
        connectBtn.setOnClickListener(v -> {
            final String origin;
            final String rawToken = tokenInput.getText().toString().trim();
            final boolean saveToken = remember.isChecked();
            final MoverApi candidate;
            try {
                origin = MoverApi.validateOrigin(serverInput.getText().toString()).toString();
                candidate = new MoverApi(origin, rawToken);
            } catch (IllegalArgumentException ex) {
                status.setTextColor(RED);
                status.setText(ex.getMessage());
                return;
            }
            cancelAutoConnect();
            address = origin;
            connections.saveAddress(origin);
            connectBtn.setEnabled(false);
            status.setTextColor(MUTED);
            status.setText("Connecting over Tailscale…");
            final int gen = ++generation;
            browseExec.execute(() -> {
                try {
                    JSONObject info = candidate.info();
                    runOnUiThread(() -> {
                        if (gen != generation) return;
                        if (!saveToken) {
                            connections.forgetToken();
                        } else if (!connections.saveToken(origin, rawToken)) {
                            toast("Connected, but token could not be saved in Keystore.");
                        }
                        tokenInput.setText("");
                        api = candidate;
                        serverInfo = info;
                        selectDefaultRemoteRoot();
                        activeTab = pendingUploads.isEmpty() ? Tab.DESKTOP : Tab.PHONE;
                        render();
                        loadRemoteFolder();
                        loadClipboardItems(false);
                    });
                } catch (Exception ex) {
                    runOnUiThread(() -> {
                        if (gen != generation) return;
                        connectBtn.setEnabled(true);
                        status.setTextColor(RED);
                        status.setText(describeError(ex));
                    });
                }
            });
        });
        form.addView(connectBtn, marginTop(dp(8)));
        form.addView(status);

        form.addView(actionButton("Paste connection string", PANEL, FG, () -> {
            ClipboardManager cm = getSystemService(ClipboardManager.class);
            ClipData clip = cm == null ? null : cm.getPrimaryClip();
            CharSequence pasted = clip == null || clip.getItemCount() != 1 ? null : clip.getItemAt(0).getText();
            try {
                String[] parts = MoverApi.parseConnectionString(pasted);
                serverInput.setText(parts[0]);
                tokenInput.setText(parts[1]);
                status.setTextColor(TEAL);
                status.setText("Filled address & token. Verify the host, then tap Connect.");
            } catch (IllegalArgumentException ex) {
                status.setTextColor(RED);
                status.setText(ex.getMessage());
            }
        }), marginTop(dp(4)));

        if (!connections.address().isEmpty()) {
            form.addView(actionButton("Forget saved connection", PANEL, RED, () -> {
                cancelAutoConnect();
                connections.forgetConnection();
                address = "";
                api = null;
                serverInfo = null;
                remoteEntries = new ArrayList<>();
                clipboardItems = new JSONArray();
                clipboardStatus = "";
                renderWithConnectMessage("Saved connection removed.");
            }), marginTop(dp(6)));
        }

        form.addView(label(
                "One-paste format:\nteamy-mover:v1 https://<desktop>.<tailnet>.ts.net:8444 <64-hex-token>\n\n"
                + "Uploads stream with SHA-256 verification and never overwrite existing desktop files. "
                + "Rotate to landscape for FileZilla-style side-by-side browsing.",
                12, MUTED), marginTop(dp(12)));
        return form;
    }

    private LinearLayout buildPhonePane() {
        LinearLayout pane = column();
        pane.setPadding(dp(12), dp(10), dp(12), dp(8));

        LinearLayout header = row();
        TextView title = label("Phone · Push to Inbox", 15, TEAL);
        title.setTypeface(null, Typeface.BOLD);
        header.addView(title, new LinearLayout.LayoutParams(0, -2, 1));
        header.addView(compactButton("+ Pick files", this::launchFilePicker));
        header.addView(compactButton("Folder", this::launchFolderPicker));
        pane.addView(header);

        ScrollView scroll = new ScrollView(this);
        LinearLayout body = column();
        scroll.addView(body);
        pane.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1));

        // Queued / shared files section
        if (!pendingUploads.isEmpty()) {
            LinearLayout queueCard = card();
            LinearLayout qHeader = row();
            qHeader.addView(label("Send Queue (" + pendingUploads.size() + ")", 14, TEAL),
                    new LinearLayout.LayoutParams(0, -2, 1));
            qHeader.addView(compactButton("Clear", () -> {
                pendingUploads.clear();
                render();
            }));
            queueCard.addView(qHeader);

            for (int i = 0; i < pendingUploads.size(); i++) {
                final int idx = i;
                final LocalDocuments.LocalItem item = pendingUploads.get(i);
                LinearLayout row = row();
                row.setPadding(0, dp(4), 0, dp(4));
                TextView info = label(item.name + "\n" + MoverApi.formatBytes(item.size), 13, FG);
                info.setPadding(0, 0, dp(6), 0);
                row.addView(info, new LinearLayout.LayoutParams(0, -2, 1));
                row.addView(compactButton(LocalDocuments.isApkFilename(item.name) ? "Install" : "Open",
                        () -> openLocalFile(item.uri, item.name, null)));
                row.addView(compactButton("Push →", () -> pushSingleItem(item, true, idx)));
                queueCard.addView(row);
            }

            Button pushAll = actionButton("Push all (" + pendingUploads.size() + ") → Desktop Inbox",
                    TEAL, BG, this::pushAllQueued);
            pushAll.setEnabled(!transferBusy);
            queueCard.addView(pushAll, marginTop(dp(6)));
            body.addView(queueCard, marginBottom(dp(10)));
        }

        // Local phone folder browser (FileZilla left pane)
        LinearLayout folderHeader = row();
        String curLocalLabel = localLabelStack.isEmpty()
                ? "No phone folder selected"
                : TextUtils.join(" / ", localLabelStack);
        TextView pathLabel = label(curLocalLabel, 13, MUTED);
        pathLabel.setSingleLine(true);
        pathLabel.setEllipsize(TextUtils.TruncateAt.START);
        folderHeader.addView(pathLabel, new LinearLayout.LayoutParams(0, -2, 1));
        if (localDocStack.size() > 1) {
            folderHeader.addView(compactButton("↑ Up", () -> {
                localDocStack.remove(localDocStack.size() - 1);
                localLabelStack.remove(localLabelStack.size() - 1);
                loadLocalFolder();
            }));
        }
        if (localTreeUri != null) {
            folderHeader.addView(compactButton("↻", this::loadLocalFolder));
        }
        body.addView(folderHeader);

        if (localTreeUri == null) {
            LinearLayout empty = card();
            empty.addView(label("Quick Push or Browse Phone", 14, FG));
            empty.addView(label(
                    "• Tap '+ Pick files' to push any file to Desktop Inbox.\n"
                    + "• Or tap 'Folder' to pick your phone's Downloads folder once for FileZilla-style browsing.\n"
                    + "• You can also use Android's Share menu → Teamy Mover from any app.",
                    13, MUTED));
            body.addView(empty, marginTop(dp(6)));
        } else {
            if (!localStatus.isEmpty()) {
                body.addView(label(localStatus, 12, MUTED));
            }
            long nowMs = System.currentTimeMillis();
            for (final LocalDocuments.LocalItem item : localEntries) {
                LinearLayout row = entryRow();
                String icon = item.isDir ? "📁 " : (LocalDocuments.isApkFilename(item.name) ? "📦 " : "📄 ");
                LinearLayout textCol = buildFileEntryTextColumn(
                        icon + item.name,
                        item.isDir || LocalDocuments.isApkFilename(item.name),
                        item.isDir,
                        item.size,
                        item.lastModifiedMs,
                        nowMs,
                        item.apkVersion);
                row.addView(textCol, new LinearLayout.LayoutParams(0, -2, 1));
                if (!item.isDir) {
                    row.addView(compactButton(LocalDocuments.isApkFilename(item.name) ? "Install" : "Open",
                            () -> openLocalFile(item.uri, item.name, null)));
                }
                row.setOnClickListener(v -> {
                    if (item.isDir) {
                        localDocStack.add(item.documentId);
                        localLabelStack.add(item.name);
                        loadLocalFolder();
                    } else {
                        confirmAndPushLocalFile(item);
                    }
                });
                body.addView(row, marginBottom(dp(5)));
            }
        }

        // Recent Downloads (quick Open / Install)
        if (!recentDownloads.isEmpty()) {
            body.addView(buildRecentDownloadsCard(), marginTop(dp(10)));
        }

        // Recent transfer receipts
        if (!transferLog.isEmpty()) {
            LinearLayout logCard = card();
            logCard.addView(label("Recent Transfers", 13, TEAL));
            for (String line : transferLog) {
                logCard.addView(label(line, 12, line.startsWith("ERR") ? RED : GREEN));
            }
            body.addView(logCard, marginTop(dp(10)));
        }

        return pane;
    }

    private LinearLayout buildDesktopPane() {
        LinearLayout pane = column();
        pane.setPadding(dp(12), dp(10), dp(12), dp(8));

        LinearLayout header = row();
        TextView title = label("Desktop · Browse & Pull", 15, TEAL);
        title.setTypeface(null, Typeface.BOLD);
        header.addView(title, new LinearLayout.LayoutParams(0, -2, 1));
        Button sortBtn = compactButton(
                remoteSortMode == RemoteEntry.SortMode.NEWEST ? "Newest" : "A–Z",
                () -> {
                    remoteSortMode = (remoteSortMode == RemoteEntry.SortMode.NEWEST)
                            ? RemoteEntry.SortMode.NAME
                            : RemoteEntry.SortMode.NEWEST;
                    remoteEntries = RemoteEntry.sorted(remoteEntries, remoteSortMode);
                    render();
                });
        sortBtn.setTextColor(MUTED);
        header.addView(sortBtn);
        if (!remotePath.isEmpty()) {
            header.addView(compactButton("↑ Up", this::navigateRemoteUp));
        }
        header.addView(compactButton("↻", this::loadRemoteFolder));
        pane.addView(header);

        // Root chips
        if (serverInfo != null) {
            JSONArray roots = serverInfo.optJSONArray("roots");
            if (roots != null && roots.length() > 0) {
                LinearLayout chipRow = row();
                chipRow.setPadding(0, dp(4), 0, dp(4));
                for (int i = 0; i < roots.length(); i++) {
                    JSONObject r = roots.optJSONObject(i);
                    if (r == null) continue;
                    final String id = r.optString("id");
                    String labelText = r.optString("label", id) + (r.optBoolean("writable") ? " (Inbox)" : "");
                    boolean active = id.equals(remoteRootId);
                    Button chip = compactButton(labelText, () -> {
                        remoteRootId = id;
                        remotePath = "";
                        loadRemoteFolder();
                    });
                    chip.setTextColor(active ? BG : FG);
                    chip.setBackgroundColor(active ? TEAL : PANEL);
                    LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-2, dp(34));
                    lp.rightMargin = dp(6);
                    chipRow.addView(chip, lp);
                }
                pane.addView(chipRow);
            }
        }

        String breadcrumb = "/" + remoteRootId + (remotePath.isEmpty() ? "" : "/" + remotePath);
        TextView crumbView = label(breadcrumb, 13, MUTED);
        crumbView.setSingleLine(true);
        crumbView.setEllipsize(TextUtils.TruncateAt.START);
        pane.addView(crumbView);

        if (!remoteStatus.isEmpty()) {
            pane.addView(label(remoteStatus, 12, remoteStatus.startsWith("Error") ? RED : MUTED));
        }

        ScrollView scroll = new ScrollView(this);
        LinearLayout listBox = column();
        scroll.addView(listBox);
        pane.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1));

        if (!recentDownloads.isEmpty()) {
            listBox.addView(buildRecentDownloadsCard(), marginBottom(dp(8)));
        }

        if (!remoteLoading && remoteEntries.isEmpty()) {
            listBox.addView(label("Folder is empty.", 13, MUTED));
        }

        long nowMs = System.currentTimeMillis();
        for (final RemoteEntry entry : remoteEntries) {
            LinearLayout row = entryRow();
            String icon = entry.isDir
                    ? "📁 "
                    : (LocalDocuments.isApkFilename(entry.name) ? "📦 " : "⬇ ");
            LinearLayout textCol = buildFileEntryTextColumn(
                    icon + entry.name,
                    entry.isDir || LocalDocuments.isApkFilename(entry.name),
                    entry.isDir,
                    entry.size,
                    entry.modifiedUnixMs,
                    nowMs,
                    entry.apkVersion);
            row.addView(textCol, new LinearLayout.LayoutParams(0, -2, 1));
            row.setOnClickListener(v -> {
                if (entry.isDir) {
                    remotePath = remotePath.isEmpty() ? entry.name : remotePath + "/" + entry.name;
                    loadRemoteFolder();
                } else {
                    confirmAndPullRemoteFile(entry);
                }
            });
            listBox.addView(row, marginBottom(dp(5)));
        }
        return pane;
    }

    private LinearLayout buildFileEntryTextColumn(
            String displayName,
            boolean emphasizeName,
            boolean isDir,
            long sizeBytes,
            long modifiedMs,
            long nowMs,
            ApkVersionInfo apkVersion) {
        LinearLayout col = column();
        TextView nameView = label(displayName, 14, FG);
        if (emphasizeName) {
            nameView.setTypeface(null, Typeface.BOLD);
        }
        nameView.setPadding(0, 0, 0, dp(2));
        col.addView(nameView);

        String ts = FileTimestampFormatter.formatActivityTimestamp(modifiedMs, nowMs);
        String prefix = isDir ? "Folder" : MoverApi.formatBytes(sizeBytes);
        SpannableStringBuilder meta = new SpannableStringBuilder();
        String apkBadge = (!isDir && apkVersion != null) ? apkVersion.displayBadge() : "";
        if (!apkBadge.isEmpty()) {
            meta.append(apkBadge);
            meta.setSpan(new ForegroundColorSpan(GREEN), 0, apkBadge.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            meta.setSpan(new StyleSpan(Typeface.BOLD), 0, apkBadge.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            meta.append(" · ");
        }
        meta.append(prefix);
        if (!ts.isEmpty()) {
            meta.append(" · ");
            int tsStart = meta.length();
            meta.append(ts);
            if (FileTimestampFormatter.isFresh(modifiedMs, nowMs)) {
                meta.setSpan(new ForegroundColorSpan(TEAL), tsStart, meta.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            }
        }
        TextView metaView = label("", 12, MUTED);
        metaView.setText(meta);
        metaView.setSingleLine(true);
        metaView.setEllipsize(TextUtils.TruncateAt.END);
        metaView.setPadding(0, 0, 0, 0);
        col.addView(metaView);
        return col;
    }

    private LinearLayout buildClipboardPane() {
        LinearLayout pane = column();
        pane.setPadding(dp(12), dp(10), dp(12), dp(8));

        LinearLayout header = row();
        TextView title = label("Shared Clipboard", 15, TEAL);
        title.setTypeface(null, Typeface.BOLD);
        header.addView(title, new LinearLayout.LayoutParams(0, -2, 1));
        header.addView(compactButton("↻ Refresh", () -> loadClipboardItems(true)));
        pane.addView(header);

        // Explicit user-triggered share actions
        LinearLayout actionCard = card();
        Button sharePhoneBtn = actionButton(
                "Share Phone Clipboard to Desktop",
                TEAL,
                BG,
                this::shareCurrentPhoneClipboard);
        actionCard.addView(sharePhoneBtn);

        LinearLayout customRow = row();
        customRow.setPadding(0, dp(6), 0, 0);
        final EditText customInput = input(
                "Or type/paste custom snippet to share…",
                "",
                InputType.TYPE_CLASS_TEXT);
        customRow.addView(customInput, new LinearLayout.LayoutParams(0, -2, 1));
        Button sendCustomBtn = compactButton("Send", () -> {
            String text = customInput.getText().toString();
            if (text.trim().isEmpty()) {
                toast("Enter text to share first.");
                return;
            }
            customInput.setText("");
            shareTextToDesktop(text, null);
        });
        sendCustomBtn.setTextColor(GREEN);
        customRow.addView(sendCustomBtn);
        actionCard.addView(customRow);

        actionCard.addView(label(
                "Strictly intentional: nothing is synced automatically. Tap Share on desktop or above to publish an item.",
                12, MUTED));
        pane.addView(actionCard, marginBottom(dp(8)));

        if (!clipboardStatus.isEmpty()) {
            pane.addView(label(clipboardStatus, 12, clipboardStatus.startsWith("Error") ? RED : MUTED));
        }

        ScrollView scroll = new ScrollView(this);
        LinearLayout listBox = column();
        scroll.addView(listBox);
        pane.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1));

        if (!clipboardLoading && clipboardItems.length() == 0) {
            LinearLayout empty = card();
            empty.addView(label("No shared clipboard items yet.", 14, FG));
            empty.addView(label(
                    "Open Teamy Mover on desktop and click Share on any Windows clipboard history item, "
                    + "or tap 'Share Phone Clipboard to Desktop' above.",
                    12, MUTED));
            listBox.addView(empty);
            return pane;
        }

        long nowMs = System.currentTimeMillis();
        for (int i = 0; i < clipboardItems.length(); i++) {
            JSONObject item = clipboardItems.optJSONObject(i);
            if (item == null) continue;
            final String id = item.optString("id", "");
            final String text = item.optString("text", "");
            final String source = item.optString("source", "desktop");
            final String itemLabel = item.optString("label", "");
            final long sharedAtMs = item.optLong("shared_at_unix_ms", 0L);
            final String openableUrl = MoverApi.extractOpenableUrl(text);

            LinearLayout itemCard = column();
            itemCard.setBackgroundColor(PANEL);
            itemCard.setPadding(dp(12), dp(10), dp(12), dp(8));

            LinearLayout metaRow = row();
            boolean fromPhone = "phone".equalsIgnoreCase(source);
            String dirText = fromPhone ? "Phone → Desktop" : "Desktop → Phone";
            TextView dirView = label(dirText, 12, fromPhone ? AMBER : TEAL);
            dirView.setTypeface(null, Typeface.BOLD);
            dirView.setPadding(0, 0, dp(8), 0);
            metaRow.addView(dirView);

            String metaSuffix = (itemLabel.isEmpty() ? "" : itemLabel + " · ")
                    + MoverApi.formatRelativeAge(sharedAtMs, nowMs)
                    + " · " + text.length() + " chars";
            TextView metaView = label(metaSuffix, 12, MUTED);
            metaView.setSingleLine(true);
            metaView.setEllipsize(TextUtils.TruncateAt.END);
            metaView.setPadding(0, 0, 0, 0);
            metaRow.addView(metaView, new LinearLayout.LayoutParams(0, -2, 1));
            itemCard.addView(metaRow);

            TextView textView = label(text, 13, FG);
            textView.setTypeface(Typeface.MONOSPACE);
            textView.setMaxLines(4);
            textView.setEllipsize(TextUtils.TruncateAt.END);
            textView.setPadding(0, dp(4), 0, dp(6));
            textView.setOnClickListener(v -> showFullClipboardDialog(text, dirText, openableUrl));
            itemCard.addView(textView);

            LinearLayout btnRow = row();
            Button copyBtn = compactButton("Copy", () -> copyTextToPhoneClipboard(text));
            copyBtn.setTextColor(TEAL);
            btnRow.addView(copyBtn);

            if (openableUrl != null) {
                Button openBtn = compactButton("Open", () -> openSharedLink(openableUrl));
                openBtn.setTextColor(GREEN);
                btnRow.addView(openBtn);
            }

            View spacer = new View(this);
            btnRow.addView(spacer, new LinearLayout.LayoutParams(0, dp(1), 1));

            Button removeBtn = compactButton("Remove", () -> deleteSharedClipboardItem(id));
            removeBtn.setTextColor(RED);
            btnRow.addView(removeBtn);

            itemCard.addView(btnRow);
            listBox.addView(itemCard, marginBottom(dp(8)));
        }
        return pane;
    }

    private void showFullClipboardDialog(final String text, String heading, final String openableUrl) {
        AlertDialog.Builder builder = new AlertDialog.Builder(this)
                .setTitle(heading)
                .setMessage(text)
                .setNegativeButton("Close", null)
                .setPositiveButton("Copy", (d, w) -> copyTextToPhoneClipboard(text));
        if (openableUrl != null) {
            builder.setNeutralButton("Open", (d, w) -> openSharedLink(openableUrl));
        }
        builder.show();
    }

    private void copyTextToPhoneClipboard(String text) {
        ClipboardManager cm = getSystemService(ClipboardManager.class);
        if (cm == null) {
            toast("Clipboard service unavailable.");
            return;
        }
        cm.setPrimaryClip(ClipData.newPlainText("Teamy Mover", text));
        toast("Copied to phone clipboard.");
    }

    private void openSharedLink(String url) {
        try {
            Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            startActivity(intent);
        } catch (ActivityNotFoundException ex) {
            toast("No app installed to open this link.");
        } catch (Exception ex) {
            toast("Could not open link: " + describeError(ex));
        }
    }

    private void shareCurrentPhoneClipboard() {
        if (api == null) {
            toast("Connect to desktop first.");
            return;
        }
        ClipboardManager cm = getSystemService(ClipboardManager.class);
        ClipData clip = cm == null ? null : cm.getPrimaryClip();
        if (clip == null || clip.getItemCount() == 0) {
            toast("Phone clipboard is empty.");
            return;
        }
        CharSequence raw = clip.getItemAt(0).coerceToText(this);
        String text = raw == null ? "" : raw.toString();
        if (text.trim().isEmpty()) {
            toast("Phone clipboard does not contain text.");
            return;
        }
        shareTextToDesktop(text, null);
    }

    private void shareTextToDesktop(final String text, final String labelText) {
        if (api == null) {
            toast("Connect to desktop first.");
            return;
        }
        final MoverApi client = api;
        clipboardStatus = "Sharing to desktop…";
        if (activeTab == Tab.CLIPBOARD) render();
        browseExec.execute(() -> {
            try {
                client.shareClipboard(text, labelText);
                JSONObject res = client.listClipboard();
                JSONArray items = res.optJSONArray("items");
                if (items == null) items = new JSONArray();
                final JSONArray finalItems = items;
                runOnUiThread(() -> {
                    clipboardItems = finalItems;
                    clipboardStatus = finalItems.length() + " shared item" + (finalItems.length() == 1 ? "" : "s");
                    toast("Shared to desktop clipboard.");
                    render();
                });
            } catch (Exception ex) {
                runOnUiThread(() -> {
                    clipboardStatus = "Error: " + describeError(ex);
                    toast("Share failed: " + describeError(ex));
                    render();
                });
            }
        });
    }

    private void deleteSharedClipboardItem(final String id) {
        if (api == null || id == null || id.isEmpty()) return;
        final MoverApi client = api;
        browseExec.execute(() -> {
            try {
                client.deleteClipboard(id);
                JSONObject res = client.listClipboard();
                JSONArray items = res.optJSONArray("items");
                if (items == null) items = new JSONArray();
                final JSONArray finalItems = items;
                runOnUiThread(() -> {
                    clipboardItems = finalItems;
                    clipboardStatus = finalItems.length() + " shared item" + (finalItems.length() == 1 ? "" : "s");
                    toast("Removed shared item.");
                    render();
                });
            } catch (Exception ex) {
                runOnUiThread(() -> {
                    clipboardStatus = "Error: " + describeError(ex);
                    toast("Remove failed: " + describeError(ex));
                    render();
                });
            }
        });
    }

    private void loadClipboardItems(final boolean showLoading) {
        if (api == null) return;
        final MoverApi client = api;
        if (showLoading) {
            clipboardLoading = true;
            clipboardStatus = "Loading shared clipboard…";
            if (activeTab == Tab.CLIPBOARD) render();
        }
        browseExec.execute(() -> {
            try {
                JSONObject res = client.listClipboard();
                JSONArray items = res.optJSONArray("items");
                if (items == null) items = new JSONArray();
                final JSONArray finalItems = items;
                runOnUiThread(() -> {
                    clipboardLoading = false;
                    clipboardItems = finalItems;
                    clipboardStatus = finalItems.length() + " shared item" + (finalItems.length() == 1 ? "" : "s");
                    render();
                });
            } catch (Exception ex) {
                runOnUiThread(() -> {
                    clipboardLoading = false;
                    if (showLoading || activeTab == Tab.CLIPBOARD) {
                        clipboardStatus = "Error: " + describeError(ex);
                        render();
                    }
                });
            }
        });
    }

    private LinearLayout buildBackupPane() {
        LinearLayout pane = column();
        pane.setPadding(dp(12), dp(10), dp(12), dp(8));

        LinearLayout header = row();
        TextView title = label("Photo Backup · Idempotent", 15, TEAL);
        title.setTypeface(null, Typeface.BOLD);
        header.addView(title, new LinearLayout.LayoutParams(0, -2, 1));
        int cached = hashCache == null ? 0 : hashCache.cachedCount();
        header.addView(label(cached + " hashed", 12, MUTED));
        pane.addView(header);

        // Source mode selector chips
        LinearLayout modeRow = row();
        modeRow.setPadding(0, dp(4), 0, dp(6));
        addSourceChip(modeRow, "Camera Roll", "camera-roll");
        addSourceChip(modeRow, "All Media", "all-media");
        addSourceChip(modeRow, "Folder (SAF)", "saf-folder");
        pane.addView(modeRow);

        if ("saf-folder".equals(backupSourceMode)) {
            LinearLayout safRow = row();
            String folderText = backupTreeUri == null
                    ? "No backup folder picked yet"
                    : "Folder: " + extractFolderLabel(LocalDocuments.treeRootDocumentId(backupTreeUri));
            TextView fLabel = label(folderText, 12, MUTED);
            fLabel.setSingleLine(true);
            fLabel.setEllipsize(TextUtils.TruncateAt.START);
            safRow.addView(fLabel, new LinearLayout.LayoutParams(0, -2, 1));
            safRow.addView(compactButton("Pick Folder", this::launchBackupFolderPicker));
            pane.addView(safRow);
        }

        int presentCount = countBackupStatus("present") + countBackupStatus("uploaded");
        int missingCount = countBackupStatus("missing");
        int tombstonedCount = countBackupStatus("tombstoned");
        int trashedCount = countBackupStatus("trashed");
        int vanishedCount = 0;
        for (BackupEntry e : backupEntries) {
            if ("missing".equals(e.status) && e.vanishedUnrecorded) vanishedCount++;
        }

        LinearLayout actionRow = row();
        Button scanBtn = actionButton("Scan & Check Desktop", TEAL, BG, this::startBackupScan);
        scanBtn.setEnabled(!transferBusy);
        LinearLayout.LayoutParams scanLp = new LinearLayout.LayoutParams(0, -2, 1);
        scanLp.rightMargin = dp(6);
        actionRow.addView(scanBtn, scanLp);

        Button uploadBtn = actionButton("Upload Missing (" + missingCount + ")",
                missingCount > 0 ? GREEN : PANEL, missingCount > 0 ? BG : MUTED, this::uploadMissingBackupItems);
        uploadBtn.setEnabled(!transferBusy && missingCount > 0);
        actionRow.addView(uploadBtn, new LinearLayout.LayoutParams(0, -2, 1));
        pane.addView(actionRow, marginBottom(dp(8)));

        ScrollView scroll = new ScrollView(this);
        LinearLayout body = column();
        scroll.addView(body);
        pane.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1));

        LinearLayout summaryCard = card();
        summaryCard.addView(label(backupSummary, 13, FG));
        if (!backupEntries.isEmpty()) {
            StringBuilder counts = new StringBuilder();
            counts.append("Present on desktop: ").append(presentCount)
                    .append("  ·  Missing: ").append(missingCount)
                    .append("  ·  Deleted on desktop: ").append(tombstonedCount);
            if (trashedCount > 0) {
                counts.append("  ·  Trashed locally: ").append(trashedCount);
            }
            if (vanishedCount > 0) {
                counts.append("\n(").append(vanishedCount)
                        .append(" previously backed up but vanished on desktop without a tombstone — safe to re-upload)");
            }
            summaryCard.addView(label(counts.toString(), 12, MUTED));
        }
        body.addView(summaryCard, marginBottom(dp(10)));

        // Deleted on Desktop (Tombstone Review Queue)
        if (tombstonedCount > 0) {
            LinearLayout tombCard = card();
            LinearLayout tHeader = row();
            TextView tTitle = label("Deleted on Desktop (" + tombstonedCount + ")", 14, AMBER);
            tTitle.setTypeface(null, Typeface.BOLD);
            tHeader.addView(tTitle, new LinearLayout.LayoutParams(0, -2, 1));

            final List<BackupEntry> mediaTombstones = new ArrayList<>();
            for (BackupEntry entry : backupEntries) {
                if ("tombstoned".equals(entry.status) && entry.candidate.isMediaStore) {
                    mediaTombstones.add(entry);
                }
            }
            if (mediaTombstones.size() >= 2 && Build.VERSION.SDK_INT >= 30) {
                Button trashAllBtn = compactButton("Trash all (" + mediaTombstones.size() + ")",
                        () -> trashMediaStoreEntries(mediaTombstones));
                trashAllBtn.setTextColor(RED);
                tHeader.addView(trashAllBtn);
            }
            tombCard.addView(tHeader);
            tombCard.addView(label(
                    "Desktop recorded intentional deletion tombstones for these photos. "
                    + "Trash them locally or Keep & Revive to unblock backup.",
                    12, MUTED));

            int rendered = 0;
            for (final BackupEntry entry : backupEntries) {
                if (!"tombstoned".equals(entry.status)) continue;
                if (rendered >= 50) {
                    tombCard.addView(label("… and " + (tombstonedCount - rendered) + " more tombstoned items", 12, MUTED));
                    break;
                }
                rendered++;
                LinearLayout itemBox = column();
                itemBox.setBackgroundColor(CARD);
                itemBox.setPadding(dp(10), dp(8), dp(10), dp(8));

                String detail = MoverApi.formatBytes(entry.candidate.size)
                        + " · Reason: " + (entry.tombstoneReason.isEmpty() ? "deleted" : entry.tombstoneReason)
                        + " (" + (entry.tombstoneBy.isEmpty() ? "desktop" : entry.tombstoneBy) + ")";
                itemBox.addView(label(entry.candidate.name + "\n" + detail, 12, FG));

                LinearLayout btnRow = row();
                Button viewBtn = compactButton("View",
                        () -> openLocalFile(entry.candidate.uri, entry.candidate.name, null));
                btnRow.addView(viewBtn);
                Button trashBtn = compactButton("Trash locally", () -> trashSingleEntry(entry));
                trashBtn.setTextColor(RED);
                btnRow.addView(trashBtn);
                Button reviveBtn = compactButton("Keep & Revive", () -> reviveBackupEntry(entry));
                reviveBtn.setTextColor(GREEN);
                btnRow.addView(reviveBtn);
                itemBox.addView(btnRow);

                tombCard.addView(itemBox, marginTop(dp(6)));
            }
            body.addView(tombCard, marginBottom(dp(10)));
        }

        // Missing items preview
        if (missingCount > 0) {
            LinearLayout missCard = card();
            missCard.addView(label("Ready to Upload (" + missingCount + ")", 14, TEAL));
            int rendered = 0;
            for (BackupEntry entry : backupEntries) {
                if (!"missing".equals(entry.status)) continue;
                if (rendered >= 30) {
                    missCard.addView(label("… and " + (missingCount - rendered) + " more missing items", 12, MUTED));
                    break;
                }
                rendered++;
                final BackupEntry clickableEntry = entry;
                String suffix = entry.vanishedUnrecorded ? " · vanished on desktop" : "";
                LinearLayout missRow = row();
                TextView missTv = label(
                        "• " + entry.candidate.name + " (" + MoverApi.formatBytes(entry.candidate.size) + suffix + ")",
                        12, FG);
                missRow.addView(missTv, new LinearLayout.LayoutParams(0, -2, 1));
                missRow.addView(compactButton("View",
                        () -> openLocalFile(clickableEntry.candidate.uri, clickableEntry.candidate.name, null)));
                missCard.addView(missRow);
            }
            body.addView(missCard, marginBottom(dp(10)));
        }

        return pane;
    }

    private void addSourceChip(LinearLayout parent, String text, final String mode) {
        boolean active = mode.equals(backupSourceMode);
        Button chip = compactButton(text, () -> {
            backupSourceMode = mode;
            connections.saveBackupSourceMode(mode);
            render();
        });
        chip.setTextColor(active ? BG : FG);
        chip.setBackgroundColor(active ? TEAL : PANEL);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-2, dp(34));
        lp.rightMargin = dp(6);
        parent.addView(chip, lp);
    }

    private int countBackupStatus(String status) {
        int count = 0;
        for (BackupEntry entry : backupEntries) {
            if (status.equals(entry.status)) count++;
        }
        return count;
    }

    private String deviceLabel() {
        String model = Build.MODEL == null ? "" : Build.MODEL.trim();
        return model.isEmpty() ? "android-phone" : "android:" + model;
    }

    private boolean ensureMediaPermissionForBackup() {
        if ("saf-folder".equals(backupSourceMode)) return true;
        if (Build.VERSION.SDK_INT >= 33) {
            boolean hasImg = checkSelfPermission(android.Manifest.permission.READ_MEDIA_IMAGES)
                    == PackageManager.PERMISSION_GRANTED;
            boolean hasVid = checkSelfPermission(android.Manifest.permission.READ_MEDIA_VIDEO)
                    == PackageManager.PERMISSION_GRANTED;
            if (hasImg || hasVid) return true;
            pendingScanAfterPermission = true;
            requestPermissions(new String[] {
                    android.Manifest.permission.READ_MEDIA_IMAGES,
                    android.Manifest.permission.READ_MEDIA_VIDEO
            }, REQ_MEDIA_PERMS);
            return false;
        }
        if (checkSelfPermission(android.Manifest.permission.READ_EXTERNAL_STORAGE)
                == PackageManager.PERMISSION_GRANTED) {
            return true;
        }
        pendingScanAfterPermission = true;
        requestPermissions(new String[] { android.Manifest.permission.READ_EXTERNAL_STORAGE }, REQ_MEDIA_PERMS);
        return false;
    }

    private void launchBackupFolderPicker() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE);
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION
                | Intent.FLAG_GRANT_WRITE_URI_PERMISSION
                | Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION);
        startActivityForResult(intent, REQ_PICK_BACKUP_FOLDER);
    }

    private void startBackupScan() {
        if (api == null) {
            toast("Connect to desktop first.");
            return;
        }
        if (transferBusy) {
            toast("Wait for the current transfer or scan to finish.");
            return;
        }
        if ("saf-folder".equals(backupSourceMode)) {
            if (backupTreeUri == null) {
                launchBackupFolderPicker();
                return;
            }
        } else if (!ensureMediaPermissionForBackup()) {
            return;
        }

        final MoverApi client = api;
        final String mode = backupSourceMode;
        final Uri safTree = backupTreeUri;
        transferBusy = true;
        transferCancel = new AtomicBoolean(false);
        final AtomicBoolean cancelFlag = transferCancel;
        setTransferProgress("Scanning phone media…", mode, -1);

        transferExec.execute(() -> {
            try {
                List<LocalDocuments.BackupCandidate> candidates = "saf-folder".equals(mode)
                        ? LocalDocuments.scanTreeRecursive(getContentResolver(), safTree, 5000)
                        : LocalDocuments.scanMediaStore(getContentResolver(), "camera-roll".equals(mode));

                final List<BackupEntry> entries = new ArrayList<>(candidates.size());
                int cacheHits = 0;
                int hashedNow = 0;
                for (int i = 0; i < candidates.size(); i++) {
                    if (cancelFlag.get()) throw new IOException("Scan cancelled.");
                    LocalDocuments.BackupCandidate c = candidates.get(i);
                    BackupEntry entry = new BackupEntry(c);
                    MediaPayloadHash.HashBundle cached = hashCache.lookup(c.cacheKey, c.size, c.modifiedKey);
                    if (cached != null) {
                        entry.hashes = cached;
                        cacheHits++;
                    } else {
                        final int idx = i + 1;
                        final int total = candidates.size();
                        postProgress("Hashing " + idx + "/" + total + ": " + c.name,
                                MoverApi.formatBytes(c.size),
                                (idx * 100) / Math.max(1, total));
                        try (InputStream in = getContentResolver().openInputStream(c.uri)) {
                            if (in == null) continue;
                            MediaPayloadHash.HashBundle bundle = MediaPayloadHash.computeStream(in, c.size, null, cancelFlag);
                            hashCache.put(c.cacheKey, c.size, c.modifiedKey, bundle);
                            entry.hashes = bundle;
                            hashedNow++;
                        }
                    }
                    entries.add(entry);
                }

                // Batch check against desktop (200 items per HTTP request).
                final int batchSize = 200;
                for (int start = 0; start < entries.size(); start += batchSize) {
                    if (cancelFlag.get()) throw new IOException("Scan cancelled.");
                    int end = Math.min(entries.size(), start + batchSize);
                    postProgress("Checking desktop (" + end + "/" + entries.size() + ")",
                            "Comparing SHA-256 & JPEG payload hashes…",
                            (end * 100) / Math.max(1, entries.size()));
                    JSONArray batchItems = new JSONArray();
                    for (int j = start; j < end; j++) {
                        BackupEntry entry = entries.get(j);
                        JSONObject itemObj = new JSONObject();
                        itemObj.put("client_id", String.valueOf(j));
                        itemObj.put("file_sha256", entry.hashes.fileSha256);
                        itemObj.put("media_payload_hash", entry.hashes.mediaPayloadHash);
                        itemObj.put("size_bytes", entry.candidate.size);
                        itemObj.put("filename", entry.candidate.name);
                        batchItems.put(itemObj);
                    }
                    JSONObject resp = client.checkBackupBatch(batchItems);
                    JSONArray results = resp.optJSONArray("results");
                    if (results != null) {
                        for (int r = 0; r < results.length(); r++) {
                            JSONObject res = results.optJSONObject(r);
                            if (res == null) continue;
                            int idx = Integer.parseInt(res.optString("client_id", "-1"));
                            if (idx < 0 || idx >= entries.size()) continue;
                            BackupEntry entry = entries.get(idx);
                            entry.status = res.optString("status", "missing");
                            entry.existingPath = res.optString("existing_path", "");
                            entry.vanishedUnrecorded = res.optBoolean("vanished_unrecorded", false);
                            entry.lastKnownPath = res.optString("last_known_path", "");
                            entry.tombstoneId = res.optString("tombstone_id", "");
                            entry.tombstoneReason = res.optString("tombstone_reason", "");
                            entry.tombstoneBy = res.optString("tombstone_by", "");
                        }
                    }
                }

                final int finalHits = cacheHits;
                final int finalHashed = hashedNow;
                runOnUiThread(() -> {
                    transferBusy = false;
                    backupEntries = entries;
                    backupSummary = "Checked " + entries.size() + " files (" + finalHits + " cached, "
                            + finalHashed + " newly hashed).";
                    render();
                });
            } catch (Exception ex) {
                runOnUiThread(() -> {
                    transferBusy = false;
                    backupSummary = "Scan failed: " + describeError(ex);
                    toast(backupSummary);
                    render();
                });
            }
        });
    }

    private void uploadMissingBackupItems() {
        if (api == null || transferBusy) return;
        final List<BackupEntry> toUpload = new ArrayList<>();
        for (BackupEntry entry : backupEntries) {
            if ("missing".equals(entry.status) && entry.hashes != null) {
                toUpload.add(entry);
            }
        }
        if (toUpload.isEmpty()) {
            toast("Everything is already backed up.");
            return;
        }
        final MoverApi client = api;
        final String devId = deviceLabel();
        transferBusy = true;
        transferCancel = new AtomicBoolean(false);
        final AtomicBoolean cancelFlag = transferCancel;
        setTransferProgress("Backing up " + toUpload.size() + " items…", "", 0);

        transferExec.execute(() -> {
            int uploaded = 0;
            int tombstoned = 0;
            int failed = 0;
            for (int i = 0; i < toUpload.size(); i++) {
                if (cancelFlag.get()) break;
                final BackupEntry entry = toUpload.get(i);
                final String prefix = "[" + (i + 1) + "/" + toUpload.size() + "] ";
                postProgress(prefix + "Uploading " + entry.candidate.name,
                        MoverApi.formatBytes(entry.candidate.size), 0);
                try (InputStream in = getContentResolver().openInputStream(entry.candidate.uri)) {
                    if (in == null) throw new IOException("Could not open phone media.");
                    JSONObject receipt = client.upload(
                            entry.candidate.name,
                            entry.candidate.size,
                            entry.hashes.fileSha256,
                            entry.hashes.mediaPayloadHash,
                            devId,
                            in,
                            (done, total) -> postProgress(prefix + "Uploading " + entry.candidate.name,
                                    MoverApi.formatBytes(done) + (total > 0 ? " / " + MoverApi.formatBytes(total) : ""),
                                    total > 0 ? (int) ((done * 100L) / total) : -1),
                            cancelFlag);
                    entry.status = "uploaded";
                    entry.existingPath = receipt.optString("saved_name", entry.candidate.name);
                    uploaded++;
                    appendLog("BACKUP OK · " + entry.existingPath + " (" + MoverApi.formatBytes(entry.candidate.size) + ")");
                } catch (MoverApi.TombstonedException tex) {
                    entry.status = "tombstoned";
                    entry.tombstoneId = tex.tombstoneId;
                    entry.tombstoneReason = tex.reason;
                    entry.tombstoneBy = tex.initiatedBy;
                    tombstoned++;
                    appendLog("TOMBSTONED · " + entry.candidate.name + " (" + tex.reason + ")");
                } catch (Exception ex) {
                    failed++;
                    appendLog("ERR BACKUP · " + entry.candidate.name + ": " + describeError(ex));
                }
            }
            final int u = uploaded;
            final int t = tombstoned;
            final int f = failed;
            runOnUiThread(() -> {
                transferBusy = false;
                backupSummary = "Backup finished: " + u + " uploaded"
                        + (t > 0 ? ", " + t + " tombstoned" : "")
                        + (f > 0 ? ", " + f + " failed" : "") + ".";
                toast(backupSummary);
                render();
                if ("inbox".equals(remoteRootId)) loadRemoteFolder();
            });
        });
    }

    private void trashSingleEntry(final BackupEntry entry) {
        if (entry.candidate.isMediaStore) {
            List<BackupEntry> one = new ArrayList<>();
            one.add(entry);
            trashMediaStoreEntries(one);
            return;
        }
        if (!entry.candidate.canDelete) {
            toast("This folder grant is read-only. Re-pick the folder to allow deleting.");
            return;
        }
        new AlertDialog.Builder(this)
                .setTitle("Delete local copy?")
                .setMessage(entry.candidate.name + "\n\nDeleted on desktop (" + entry.tombstoneReason
                        + "). Permanently delete this file from the selected SAF folder?")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Delete", (d, w) -> transferExec.execute(() -> {
                    boolean deleted = false;
                    try {
                        deleted = DocumentsContract.deleteDocument(getContentResolver(), entry.candidate.uri);
                    } catch (Exception ignored) {
                        deleted = false;
                    }
                    final boolean ok = deleted;
                    runOnUiThread(() -> {
                        if (ok) {
                            entry.status = "trashed";
                            toast("Deleted " + entry.candidate.name);
                        } else {
                            toast("Could not delete " + entry.candidate.name);
                        }
                        render();
                    });
                }))
                .show();
    }

    private void trashMediaStoreEntries(List<BackupEntry> entries) {
        if (entries.isEmpty()) return;
        if (Build.VERSION.SDK_INT >= 30) {
            List<Uri> uris = new ArrayList<>(entries.size());
            for (BackupEntry e : entries) {
                uris.add(e.candidate.uri);
            }
            try {
                PendingIntent pi = MediaStore.createTrashRequest(getContentResolver(), uris, true);
                pendingTrashEntries = new ArrayList<>(entries);
                startIntentSenderForResult(pi.getIntentSender(), REQ_TRASH_MEDIA, null, 0, 0, 0);
            } catch (IntentSender.SendIntentException ex) {
                pendingTrashEntries.clear();
                toast("Could not open Android Trash confirmation: " + ex.getMessage());
            } catch (Exception ex) {
                pendingTrashEntries.clear();
                toast("Trash request unavailable: " + ex.getMessage());
            }
        } else {
            toast("MediaStore trash requires Android 11+ (API 30).");
        }
    }

    private void reviveBackupEntry(final BackupEntry entry) {
        if (api == null || entry.tombstoneId == null || entry.tombstoneId.isEmpty()) return;
        final MoverApi client = api;
        final String devId = deviceLabel();
        transferExec.execute(() -> {
            try {
                client.reviveTombstone(entry.tombstoneId, devId, "keep-from-phone");
                runOnUiThread(() -> {
                    entry.status = "missing";
                    entry.tombstoneId = "";
                    entry.tombstoneReason = "";
                    toast("Revived " + entry.candidate.name + " — ready to keep or re-upload.");
                    render();
                });
            } catch (Exception ex) {
                runOnUiThread(() -> toast("Revive failed: " + describeError(ex)));
            }
        });
    }

    private void navigateRemoteUp() {
        if (remotePath.isEmpty()) return;
        int slash = remotePath.lastIndexOf('/');
        remotePath = slash > 0 ? remotePath.substring(0, slash) : "";
        loadRemoteFolder();
    }

    private void loadRemoteFolder() {
        if (api == null) return;
        final MoverApi client = api;
        final String rootId = remoteRootId;
        final String path = remotePath;
        final int gen = ++generation;
        remoteLoading = true;
        remoteStatus = "Loading…";
        render();
        browseExec.execute(() -> {
            try {
                JSONObject res = client.list(rootId, path);
                final List<RemoteEntry> parsed = RemoteEntry.listFromJson(res.optJSONArray("entries"));
                runOnUiThread(() -> {
                    if (gen != generation) return;
                    remoteLoading = false;
                    remoteEntries = RemoteEntry.sorted(parsed, remoteSortMode);
                    remoteStatus = remoteEntries.size() + " item" + (remoteEntries.size() == 1 ? "" : "s");
                    render();
                });
            } catch (Exception ex) {
                runOnUiThread(() -> {
                    if (gen != generation) return;
                    remoteLoading = false;
                    remoteStatus = "Error: " + describeError(ex);
                    render();
                });
            }
        });
    }

    private void launchFilePicker() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
        startActivityForResult(intent, REQ_PICK_FILES);
    }

    private void launchFolderPicker() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE);
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION);
        startActivityForResult(intent, REQ_PICK_FOLDER);
    }

    private void confirmAndPushLocalFile(final LocalDocuments.LocalItem item) {
        if (transferBusy) {
            toast("Wait for the current transfer to finish.");
            return;
        }
        String openLabel = LocalDocuments.isApkFilename(item.name) ? "Install APK" : "Open";
        String apkSummary = item.apkVersion != null ? item.apkVersion.formatDialogSummary() : "";
        StringBuilder msg = new StringBuilder();
        if (!apkSummary.isEmpty()) {
            msg.append(apkSummary).append("\n");
        }
        msg.append(MoverApi.formatBytes(item.size)).append("\n\n")
                .append("Open this file on your phone, or stream it to Desktop Inbox with SHA-256 verification.");
        new AlertDialog.Builder(this)
                .setTitle(item.name)
                .setMessage(msg.toString())
                .setNegativeButton("Cancel", null)
                .setNeutralButton(openLabel, (d, w) -> openLocalFile(item.uri, item.name, null))
                .setPositiveButton("Push →", (d, w) -> pushSingleItem(item, false, -1))
                .show();
    }

    private void pushSingleItem(final LocalDocuments.LocalItem item, final boolean removeFromQueue, final int queueIdx) {
        if (api == null) {
            toast("Connect to desktop first.");
            return;
        }
        if (transferBusy) {
            toast("A transfer is already running.");
            return;
        }
        final List<LocalDocuments.LocalItem> batch = new ArrayList<>();
        batch.add(item);
        runUploadBatch(batch, removeFromQueue, queueIdx);
    }

    private void pushAllQueued() {
        if (api == null || pendingUploads.isEmpty() || transferBusy) return;
        final List<LocalDocuments.LocalItem> batch = new ArrayList<>(pendingUploads);
        runUploadBatch(batch, true, -2);
    }

    private void runUploadBatch(final List<LocalDocuments.LocalItem> items, final boolean removeQueued, final int singleIdx) {
        final MoverApi client = api;
        transferBusy = true;
        transferCancel = new AtomicBoolean(false);
        final AtomicBoolean cancelFlag = transferCancel;
        setTransferProgress("Preparing upload…", "", -1);

        transferExec.execute(() -> {
            int succeeded = 0;
            for (int i = 0; i < items.size(); i++) {
                if (cancelFlag.get()) break;
                final LocalDocuments.LocalItem item = items.get(i);
                final String prefix = items.size() > 1 ? "[" + (i + 1) + "/" + items.size() + "] " : "";
                try {
                    postProgress(prefix + "Hashing " + item.name, "Computing SHA-256 & payload hash…", 0);
                    final MediaPayloadHash.HashBundle hashes;
                    try (InputStream hashStream = getContentResolver().openInputStream(item.uri)) {
                        if (hashStream == null) throw new IOException("Could not open phone file.");
                        hashes = MediaPayloadHash.computeStream(hashStream, item.size,
                                (done, total) -> postProgress(prefix + "Hashing " + item.name,
                                        MoverApi.formatBytes(done) + (total > 0 ? " / " + MoverApi.formatBytes(total) : ""),
                                        total > 0 ? (int) ((done * 100L) / total) : -1),
                                cancelFlag);
                    }
                    postProgress(prefix + "Uploading " + item.name, "Streaming to desktop inbox…", 0);
                    final JSONObject receipt;
                    try (InputStream uploadStream = getContentResolver().openInputStream(item.uri)) {
                        if (uploadStream == null) throw new IOException("Could not reopen phone file.");
                        receipt = client.upload(item.name, item.size, hashes.fileSha256,
                                hashes.mediaPayloadHash, deviceLabel(), uploadStream,
                                (done, total) -> postProgress(prefix + "Uploading " + item.name,
                                        MoverApi.formatBytes(done) + (total > 0 ? " / " + MoverApi.formatBytes(total) : ""),
                                        total > 0 ? (int) ((done * 100L) / total) : -1),
                                cancelFlag);
                    }
                    String savedName = receipt.optString("saved_name", item.name);
                    long bytes = receipt.optLong("bytes", item.size);
                    String digest = receipt.optString("sha256", hashes.fileSha256);
                    String shortSha = digest.length() >= 10 ? digest.substring(0, 10) : digest;
                    appendLog("PUSH OK · " + savedName + " (" + MoverApi.formatBytes(bytes) + " · sha256:" + shortSha + ")");
                    succeeded++;
                } catch (MoverApi.TombstonedException tex) {
                    appendLog("TOMBSTONED · " + item.name + ": " + tex.reason + " (use Backup tab to revive)");
                } catch (Exception ex) {
                    appendLog("ERR PUSH · " + item.name + ": " + describeError(ex));
                }
            }
            final int doneCount = succeeded;
            runOnUiThread(() -> {
                transferBusy = false;
                if (removeQueued && doneCount > 0) {
                    if (singleIdx == -2 && doneCount == items.size()) {
                        pendingUploads.clear();
                    } else if (singleIdx >= 0 && singleIdx < pendingUploads.size()) {
                        pendingUploads.remove(singleIdx);
                    }
                }
                toast(doneCount > 0
                        ? "Pushed " + doneCount + " file" + (doneCount == 1 ? "" : "s") + " to Desktop Inbox."
                        : "Upload did not complete.");
                render();
                if ("inbox".equals(remoteRootId)) loadRemoteFolder();
            });
        });
    }

    private void confirmAndPullRemoteFile(final RemoteEntry entry) {
        if (transferBusy) {
            toast("Wait for the current transfer to finish.");
            return;
        }
        boolean isApk = LocalDocuments.isApkFilename(entry.name);
        String title = isApk ? "Download APK to Phone?" : "Download to Phone?";
        String openLabel = isApk ? "← Download & Install" : "← Download & Open";
        String meta = FileTimestampFormatter.formatFileMeta(
                false, entry.size, entry.modifiedUnixMs, System.currentTimeMillis());
        String apkSummary = entry.apkVersion != null ? entry.apkVersion.formatDialogSummary() : "";
        StringBuilder msg = new StringBuilder();
        msg.append(entry.name);
        if (!apkSummary.isEmpty()) {
            msg.append("\n").append(apkSummary);
        }
        msg.append("\n").append(meta);
        msg.append("\n\nSaves into Downloads/TeamyMover/ on this phone.");
        new AlertDialog.Builder(this)
                .setTitle(title)
                .setMessage(msg.toString())
                .setNegativeButton("Cancel", null)
                .setNeutralButton("← Download only", (d, w) -> pullRemoteFile(entry.name, entry.size, entry.apkVersion, false))
                .setPositiveButton(openLabel, (d, w) -> pullRemoteFile(entry.name, entry.size, entry.apkVersion, true))
                .show();
    }

    private void pullRemoteFile(
            final String name,
            final long expectedSize,
            final ApkVersionInfo apkVersion,
            final boolean openAfterDownload) {
        if (api == null || transferBusy) return;
        final MoverApi client = api;
        final String rootId = remoteRootId;
        final String relPath = remotePath.isEmpty() ? name : remotePath + "/" + name;

        transferBusy = true;
        transferCancel = new AtomicBoolean(false);
        final AtomicBoolean cancelFlag = transferCancel;
        setTransferProgress("Downloading " + name, "Starting…", 0);

        transferExec.execute(() -> {
            LocalDocuments.DownloadTarget target = null;
            try {
                target = LocalDocuments.openDownloadDestination(this, name);
                MoverApi.DownloadResult res;
                try {
                    res = client.download(rootId, relPath, target.stream,
                            (done, total) -> {
                                long denom = total > 0 ? total : expectedSize;
                                postProgress("Downloading " + name,
                                        MoverApi.formatBytes(done) + (denom > 0 ? " / " + MoverApi.formatBytes(denom) : ""),
                                        denom > 0 ? (int) ((done * 100L) / denom) : -1);
                            },
                            cancelFlag);
                } finally {
                    target.stream.close();
                }
                LocalDocuments.finalizeDownload(this, target, true);
                String shortSha = res.sha256.length() >= 10 ? res.sha256.substring(0, 10) : res.sha256;
                appendLog("PULL OK · " + target.displayLocation + " (" + MoverApi.formatBytes(res.bytes) + " · sha256:" + shortSha + ")");
                final String destLabel = target.displayLocation;
                final Uri savedUri = target.mediaUri;
                final String mimeType = target.mimeType;
                final long savedBytes = res.bytes;
                runOnUiThread(() -> {
                    transferBusy = false;
                    if (savedUri != null) {
                        recentDownloads.add(0, new RecentDownload(name, savedUri, mimeType, destLabel, savedBytes, apkVersion));
                        while (recentDownloads.size() > 8) {
                            recentDownloads.remove(recentDownloads.size() - 1);
                        }
                    }
                    toast("Saved to " + destLabel);
                    render();
                    if (openAfterDownload && savedUri != null) {
                        openLocalFile(savedUri, name, mimeType);
                    }
                });
            } catch (Exception ex) {
                if (target != null) {
                    LocalDocuments.finalizeDownload(this, target, false);
                }
                appendLog("ERR PULL · " + name + ": " + describeError(ex));
                runOnUiThread(() -> {
                    transferBusy = false;
                    toast("Download failed: " + describeError(ex));
                    render();
                });
            }
        });
    }

    private LinearLayout buildRecentDownloadsCard() {
        LinearLayout box = card();
        LinearLayout hdr = row();
        hdr.addView(label("Downloaded Files (" + recentDownloads.size() + ")", 13, TEAL),
                new LinearLayout.LayoutParams(0, -2, 1));
        hdr.addView(compactButton("Clear", () -> {
            recentDownloads.clear();
            render();
        }));
        box.addView(hdr);

        for (final RecentDownload dl : recentDownloads) {
            LinearLayout itemRow = row();
            itemRow.setPadding(0, dp(3), 0, dp(3));
            boolean isApk = LocalDocuments.isApkFilename(dl.name);
            String icon = isApk ? "📦 " : "📄 ";
            String badge = dl.apkVersion != null ? dl.apkVersion.displayBadge() : "";
            String subline = (badge.isEmpty() ? "" : (badge + " · "))
                    + MoverApi.formatBytes(dl.size) + " · " + dl.displayLocation;
            TextView tv = label(icon + dl.name + "\n" + subline, 12, FG);
            tv.setPadding(0, 0, dp(6), 0);
            itemRow.addView(tv, new LinearLayout.LayoutParams(0, -2, 1));
            Button openBtn = compactButton(isApk ? "Install" : "Open",
                    () -> openLocalFile(dl.uri, dl.name, dl.mimeType));
            openBtn.setTextColor(isApk ? GREEN : TEAL);
            itemRow.addView(openBtn);
            box.addView(itemRow);
        }
        return box;
    }

    private void openLocalFile(final Uri uri, final String filename, final String mimeTypeHint) {
        if (uri == null) {
            toast("File URI unavailable.");
            return;
        }
        String mime = (mimeTypeHint != null && !mimeTypeHint.isEmpty())
                ? mimeTypeHint
                : LocalDocuments.guessMimeType(filename);
        if (LocalDocuments.isApkFilename(filename)
                || "application/vnd.android.package-archive".equalsIgnoreCase(mime)) {
            installApkFromUri(uri, filename == null ? "update.apk" : filename);
            return;
        }
        try {
            Intent view = new Intent(Intent.ACTION_VIEW);
            view.setDataAndType(uri, mime);
            view.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK);
            startActivity(view);
        } catch (ActivityNotFoundException noDirectApp) {
            try {
                Intent fallback = new Intent(Intent.ACTION_VIEW);
                fallback.setDataAndType(uri, "*/*");
                fallback.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                startActivity(Intent.createChooser(fallback, "Open " + (filename == null ? "file" : filename)));
            } catch (Exception ex) {
                toast("No app installed to open " + (filename == null ? "this file" : filename) + ".");
            }
        } catch (Exception ex) {
            toast("Could not open file: " + describeError(ex));
        }
    }

    private void installApkFromUri(final Uri apkUri, final String filename) {
        if (Build.VERSION.SDK_INT >= 26 && !getPackageManager().canRequestPackageInstalls()) {
            pendingApkInstallUri = apkUri;
            pendingApkInstallName = filename;
            new AlertDialog.Builder(this)
                    .setTitle("Allow APK Installs?")
                    .setMessage("Android requires 'Install unknown apps' permission for Teamy Mover before it can launch APK installations directly.\n\n"
                            + "Tap Open Settings, enable the toggle, then press Back to continue installing " + filename + ".")
                    .setNegativeButton("Cancel", null)
                    .setPositiveButton("Open Settings", (d, w) -> {
                        Intent settings = new Intent(
                                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                                Uri.parse("package:" + getPackageName()));
                        startActivityForResult(settings, REQ_UNKNOWN_SOURCES);
                    })
                    .show();
            return;
        }

        toast("Preparing " + filename + " for install…");
        transferExec.execute(() -> {
            PackageInstaller.Session session = null;
            try {
                PackageInstaller installer = getPackageManager().getPackageInstaller();
                PackageInstaller.SessionParams params =
                        new PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL);
                int sessionId = installer.createSession(params);
                session = installer.openSession(sessionId);
                try (InputStream in = getContentResolver().openInputStream(apkUri)) {
                    if (in == null) {
                        throw new IOException("Could not open APK stream.");
                    }
                    try (OutputStream out = session.openWrite("package", 0, -1)) {
                        byte[] buf = new byte[64 * 1024];
                        int n;
                        while ((n = in.read(buf)) != -1) {
                            out.write(buf, 0, n);
                        }
                        session.fsync(out);
                    }
                }
                Intent callback = new Intent(this, MainActivity.class);
                callback.setAction(ACTION_INSTALL_RESULT);
                callback.putExtra("apk_name", filename);
                int flags = PendingIntent.FLAG_UPDATE_CURRENT;
                if (Build.VERSION.SDK_INT >= 31) {
                    flags |= PendingIntent.FLAG_MUTABLE;
                }
                PendingIntent pending = PendingIntent.getActivity(this, sessionId, callback, flags);
                session.commit(pending.getIntentSender());
                session.close();
                session = null;
            } catch (Exception ex) {
                if (session != null) {
                    try {
                        session.abandon();
                    } catch (Exception ignored) {
                        // Best-effort cleanup.
                    }
                }
                runOnUiThread(() -> toast("APK install error: " + describeError(ex)));
            }
        });
    }

    private boolean handleInstallResultIntent(Intent intent) {
        if (intent == null || !ACTION_INSTALL_RESULT.equals(intent.getAction())) {
            return false;
        }
        int status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE);
        String apkName = intent.getStringExtra("apk_name");
        if (apkName == null || apkName.isEmpty()) apkName = "APK";

        if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            Intent confirm = getParcelableExtraIntent(intent, Intent.EXTRA_INTENT);
            if (confirm != null) {
                try {
                    confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    startActivity(confirm);
                } catch (Exception ex) {
                    toast("Could not launch Android installer prompt: " + describeError(ex));
                }
            }
            return true;
        }
        if (status == PackageInstaller.STATUS_SUCCESS) {
            appendLog("INSTALL OK · " + apkName);
            toast("Installed " + apkName);
            render();
            return true;
        }
        if (status == PackageInstaller.STATUS_FAILURE_ABORTED) {
            toast("Installation cancelled.");
            return true;
        }
        String msg = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE);
        String detail = (msg != null && !msg.isEmpty()) ? msg : ("Install failed (code " + status + ").");
        appendLog("ERR INSTALL · " + apkName + ": " + detail);
        new AlertDialog.Builder(this)
                .setTitle("APK Install Failed")
                .setMessage(detail)
                .setPositiveButton("OK", null)
                .show();
        render();
        return true;
    }

    private void appendLog(final String entry) {
        runOnUiThread(() -> {
            transferLog.add(0, entry);
            while (transferLog.size() > 12) {
                transferLog.remove(transferLog.size() - 1);
            }
        });
    }

    private void postProgress(final String title, final String detail, final int pct) {
        runOnUiThread(() -> setTransferProgress(title, detail, pct));
    }

    private void setTransferProgress(String title, String detail, int pct) {
        transferHeadline = title;
        transferDetail = detail;
        transferPercent = pct;
        updateTransferBarViews();
    }

    private static String describeError(Exception ex) {
        if (ex instanceof UnknownHostException) return "Could not resolve the Tailscale host. Is Tailscale connected?";
        if (ex instanceof ConnectException) return "Could not reach desktop. Check `teamy-mover serve` and `tailscale serve`.";
        if (ex instanceof SocketTimeoutException) return "Connection timed out.";
        if (ex instanceof SSLException) return "TLS error while connecting to Tailscale Serve.";
        return ex.getMessage() == null ? ex.getClass().getSimpleName() : ex.getMessage();
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private LinearLayout column() {
        LinearLayout v = new LinearLayout(this);
        v.setOrientation(LinearLayout.VERTICAL);
        return v;
    }

    private LinearLayout row() {
        LinearLayout v = new LinearLayout(this);
        v.setOrientation(LinearLayout.HORIZONTAL);
        v.setGravity(Gravity.CENTER_VERTICAL);
        return v;
    }

    private LinearLayout card() {
        LinearLayout v = column();
        v.setBackgroundColor(PANEL);
        v.setPadding(dp(12), dp(10), dp(12), dp(10));
        return v;
    }

    private LinearLayout entryRow() {
        LinearLayout v = row();
        v.setBackgroundColor(PANEL);
        v.setPadding(dp(12), dp(10), dp(12), dp(10));
        v.setMinimumHeight(dp(54));
        v.setClickable(true);
        v.setFocusable(true);
        v.setBackground(new RippleDrawable(
                ColorStateList.valueOf(0x3370e7cf),
                new ColorDrawable(PANEL),
                new ColorDrawable(0xffffffff)));
        return v;
    }

    private TextView label(String text, int sp, int color) {
        TextView v = new TextView(this);
        v.setText(text);
        v.setTextSize(sp);
        v.setTextColor(color);
        v.setPadding(dp(2), dp(3), dp(2), dp(3));
        return v;
    }

    private EditText input(String hint, String initial, int type) {
        EditText v = new EditText(this);
        v.setSingleLine(true);
        v.setInputType(type);
        v.setText(initial);
        v.setHint(hint);
        v.setTextColor(FG);
        v.setHintTextColor(MUTED);
        v.setSaveEnabled(false);
        return v;
    }

    private Button actionButton(String text, int bg, int fg, Runnable click) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setTextColor(fg);
        b.setBackgroundColor(bg);
        b.setTypeface(null, Typeface.BOLD);
        b.setOnClickListener(v -> click.run());
        return b;
    }

    private Button compactButton(String text, Runnable click) {
        Button b = new Button(this, null, android.R.attr.borderlessButtonStyle);
        b.setText(text);
        b.setAllCaps(false);
        b.setTextSize(13);
        b.setTextColor(TEAL);
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setPadding(dp(10), dp(4), dp(10), dp(4));
        b.setBackground(new RippleDrawable(
                ColorStateList.valueOf(0x3370e7cf),
                null,
                new ColorDrawable(0xffffffff)));
        b.setOnClickListener(v -> click.run());
        return b;
    }

    private LinearLayout.LayoutParams marginTop(int px) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.topMargin = px;
        return lp;
    }

    private LinearLayout.LayoutParams marginBottom(int px) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.bottomMargin = px;
        return lp;
    }

    private void toast(String message) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show();
    }
}
