package app.teamy.mover;

import android.content.ContentResolver;
import android.content.ContentUris;
import android.content.ContentValues;
import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.DocumentsContract;
import android.provider.MediaStore;
import android.provider.OpenableColumns;
import android.webkit.MimeTypeMap;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.List;
import java.util.Locale;

/** Android file helpers backed by Storage Access Framework and MediaStore. */
final class LocalDocuments {
    static final class LocalItem {
        final Uri uri;
        final String documentId;
        final String name;
        final boolean isDir;
        final long size;
        final long lastModifiedMs;
        final ApkVersionInfo apkVersion;

        LocalItem(Uri uri, String documentId, String name, boolean isDir, long size) {
            this(uri, documentId, name, isDir, size, 0L, null);
        }

        LocalItem(Uri uri, String documentId, String name, boolean isDir, long size, long lastModifiedMs) {
            this(uri, documentId, name, isDir, size, lastModifiedMs, null);
        }

        LocalItem(
                Uri uri,
                String documentId,
                String name,
                boolean isDir,
                long size,
                long lastModifiedMs,
                ApkVersionInfo apkVersion) {
            this.uri = uri;
            this.documentId = documentId;
            this.name = name;
            this.isDir = isDir;
            this.size = size;
            this.lastModifiedMs = Math.max(0L, lastModifiedMs);
            this.apkVersion = isDir ? null : apkVersion;
        }
    }

    static final class BackupCandidate {
        final String cacheKey;
        final Uri uri;
        final String name;
        final String folderLabel;
        final long size;
        final long modifiedKey;
        final boolean isMediaStore;
        final boolean canDelete;

        BackupCandidate(
                String cacheKey,
                Uri uri,
                String name,
                String folderLabel,
                long size,
                long modifiedKey,
                boolean isMediaStore,
                boolean canDelete) {
            this.cacheKey = cacheKey;
            this.uri = uri;
            this.name = name;
            this.folderLabel = folderLabel;
            this.size = size;
            this.modifiedKey = modifiedKey;
            this.isMediaStore = isMediaStore;
            this.canDelete = canDelete;
        }
    }

    static final class DownloadTarget {
        final OutputStream stream;
        final String displayLocation;
        final Uri mediaUri;
        final String mimeType;

        DownloadTarget(OutputStream stream, String displayLocation, Uri mediaUri, String mimeType) {
            this.stream = stream;
            this.displayLocation = displayLocation;
            this.mediaUri = mediaUri;
            this.mimeType = mimeType;
        }
    }

    static String guessMimeType(String filename) {
        if (filename == null) return "application/octet-stream";
        int dot = filename.lastIndexOf('.');
        if (dot < 0 || dot + 1 >= filename.length()) {
            return "application/octet-stream";
        }
        String ext = filename.substring(dot + 1).toLowerCase(Locale.ROOT);
        switch (ext) {
            case "apk": return "application/vnd.android.package-archive";
            case "jpg":
            case "jpeg": return "image/jpeg";
            case "png": return "image/png";
            case "webp": return "image/webp";
            case "gif": return "image/gif";
            case "heic":
            case "heif": return "image/heic";
            case "bmp": return "image/bmp";
            case "mp4":
            case "m4v": return "video/mp4";
            case "webm": return "video/webm";
            case "mkv": return "video/x-matroska";
            case "mov": return "video/quicktime";
            case "mp3": return "audio/mpeg";
            case "wav": return "audio/wav";
            case "m4a": return "audio/mp4";
            case "ogg":
            case "opus": return "audio/ogg";
            case "pdf": return "application/pdf";
            case "zip": return "application/zip";
            case "json":
            case "ndjson":
            case "txt":
            case "log":
            case "md":
            case "csv":
            case "toml":
            case "yaml":
            case "yml":
            case "rs":
            case "java": return "text/plain";
            default:
                break;
        }
        try {
            MimeTypeMap map = MimeTypeMap.getSingleton();
            if (map != null) {
                String detected = map.getMimeTypeFromExtension(ext);
                if (detected != null && !detected.isEmpty()) {
                    return detected;
                }
            }
        } catch (Throwable ignored) {
            // Host JVM unit tests run against stub android.jar where MimeTypeMap throws.
        }
        return "application/octet-stream";
    }

    static boolean isApkFilename(String filename) {
        return filename != null && filename.toLowerCase(Locale.ROOT).endsWith(".apk");
    }

    private LocalDocuments() {}

    static LocalItem inspectUri(ContentResolver resolver, Uri uri) {
        String name = "shared-file.bin";
        long size = -1L;
        try (Cursor cursor = resolver.query(
                uri,
                new String[] { OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE },
                null,
                null,
                null)) {
            if (cursor != null && cursor.moveToFirst()) {
                int nameCol = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                int sizeCol = cursor.getColumnIndex(OpenableColumns.SIZE);
                if (nameCol >= 0 && !cursor.isNull(nameCol)) {
                    String candidate = cursor.getString(nameCol);
                    if (candidate != null && !candidate.trim().isEmpty()) {
                        name = candidate.trim();
                    }
                }
                if (sizeCol >= 0 && !cursor.isNull(sizeCol)) {
                    size = cursor.getLong(sizeCol);
                }
            }
        } catch (Exception ignored) {
            String last = uri.getLastPathSegment();
            if (last != null && !last.trim().isEmpty()) {
                int slash = last.lastIndexOf('/');
                name = slash >= 0 ? last.substring(slash + 1) : last;
            }
        }
        return new LocalItem(uri, "", name, false, size);
    }

    static String treeRootDocumentId(Uri treeUri) {
        return DocumentsContract.getTreeDocumentId(treeUri);
    }

    static List<LocalItem> listTreeChildren(ContentResolver resolver, Uri treeUri, String parentDocId) {
        return listTreeChildren(null, resolver, treeUri, parentDocId);
    }

    static List<LocalItem> listTreeChildren(
            Context context,
            ContentResolver resolver,
            Uri treeUri,
            String parentDocId) {
        List<LocalItem> items = new ArrayList<>();
        Uri childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parentDocId);
        String[] projection = new String[] {
                DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                DocumentsContract.Document.COLUMN_MIME_TYPE,
                DocumentsContract.Document.COLUMN_SIZE,
                DocumentsContract.Document.COLUMN_LAST_MODIFIED
        };
        try (Cursor cursor = resolver.query(childrenUri, projection, null, null, null)) {
            if (cursor != null) {
                while (cursor.moveToNext()) {
                    String docId = cursor.getString(0);
                    String name = cursor.getString(1);
                    String mime = cursor.getString(2);
                    long size = cursor.isNull(3) ? -1L : cursor.getLong(3);
                    long modifiedMs = cursor.isNull(4) ? 0L : cursor.getLong(4);
                    if (docId == null || name == null || name.isEmpty()) continue;
                    boolean isDir = DocumentsContract.Document.MIME_TYPE_DIR.equals(mime);
                    Uri docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, docId);
                    ApkVersionInfo apkVersion = (!isDir && context != null)
                            ? readLocalApkVersion(context, docUri, docId, name)
                            : null;
                    items.add(new LocalItem(
                            docUri,
                            docId,
                            name,
                            isDir,
                            isDir ? 0L : size,
                            modifiedMs,
                            apkVersion));
                }
            }
        }
        Collections.sort(items, new Comparator<LocalItem>() {
            @Override
            public int compare(LocalItem a, LocalItem b) {
                if (a.isDir != b.isDir) return a.isDir ? -1 : 1;
                int byTime = Long.compare(b.lastModifiedMs, a.lastModifiedMs);
                if (byTime != 0) return byTime;
                return a.name.toLowerCase(Locale.ROOT).compareTo(b.name.toLowerCase(Locale.ROOT));
            }
        });
        return items;
    }

    /**
     * Best-effort local APK version extraction via Android's {@link PackageManager#getPackageArchiveInfo}
     * when a direct readable file path is available for the document. Never copies large files or fails
     * directory browsing.
     */
    @SuppressWarnings("deprecation")
    static ApkVersionInfo readLocalApkVersion(Context context, Uri uri, String docId, String name) {
        if (context == null || !isApkFilename(name)) return null;
        try {
            File file = resolveReadableLocalFile(uri, docId);
            if (file == null || !file.isFile() || !file.canRead()) {
                return null;
            }
            PackageManager pm = context.getPackageManager();
            if (pm == null) return null;
            PackageInfo info = pm.getPackageArchiveInfo(file.getAbsolutePath(), 0);
            if (info == null) return null;
            long versionCode = Build.VERSION.SDK_INT >= 28
                    ? info.getLongVersionCode()
                    : (long) info.versionCode;
            return ApkVersionInfo.of(info.packageName, info.versionName, Long.valueOf(versionCode));
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static File resolveReadableLocalFile(Uri uri, String docId) {
        if (uri != null && "file".equalsIgnoreCase(uri.getScheme())) {
            String path = uri.getPath();
            if (path != null && !path.isEmpty()) {
                return new File(path);
            }
        }
        if (docId != null && docId.startsWith("primary:")) {
            String rel = docId.substring("primary:".length());
            if (!rel.isEmpty() && !rel.contains("..")) {
                File root = Environment.getExternalStorageDirectory();
                if (root != null) {
                    return new File(root, rel);
                }
            }
        }
        return null;
    }

    static List<BackupCandidate> scanMediaStore(ContentResolver resolver, boolean cameraOnly) {
        List<BackupCandidate> results = new ArrayList<>();
        queryMediaCollection(resolver, MediaStore.Images.Media.EXTERNAL_CONTENT_URI, "img", cameraOnly, results);
        queryMediaCollection(resolver, MediaStore.Video.Media.EXTERNAL_CONTENT_URI, "vid", cameraOnly, results);
        Collections.sort(results, new Comparator<BackupCandidate>() {
            @Override
            public int compare(BackupCandidate a, BackupCandidate b) {
                return Long.compare(b.modifiedKey, a.modifiedKey);
            }
        });
        return results;
    }

    private static void queryMediaCollection(
            ContentResolver resolver,
            Uri collection,
            String kindPrefix,
            boolean cameraOnly,
            List<BackupCandidate> out) {
        List<String> cols = new ArrayList<>();
        cols.add(MediaStore.MediaColumns._ID);
        cols.add(MediaStore.MediaColumns.DISPLAY_NAME);
        cols.add(MediaStore.MediaColumns.SIZE);
        cols.add(MediaStore.MediaColumns.DATE_MODIFIED);
        if (Build.VERSION.SDK_INT >= 29) {
            cols.add(MediaStore.MediaColumns.RELATIVE_PATH);
        }
        String selection = null;
        String[] selectionArgs = null;
        if (cameraOnly && Build.VERSION.SDK_INT >= 29) {
            selection = MediaStore.MediaColumns.RELATIVE_PATH + " LIKE ?";
            selectionArgs = new String[] { "DCIM/Camera%" };
        }
        try (Cursor cursor = resolver.query(
                collection,
                cols.toArray(new String[0]),
                selection,
                selectionArgs,
                MediaStore.MediaColumns.DATE_MODIFIED + " DESC")) {
            if (cursor == null) return;
            while (cursor.moveToNext()) {
                long id = cursor.getLong(0);
                String name = cursor.getString(1);
                long size = cursor.isNull(2) ? -1L : cursor.getLong(2);
                long modifiedSec = cursor.isNull(3) ? 0L : cursor.getLong(3);
                String relPath = (cols.size() > 4 && !cursor.isNull(4)) ? cursor.getString(4) : "MediaStore";
                if (name == null || name.isEmpty() || size <= 0) continue;
                Uri itemUri = ContentUris.withAppendedId(collection, id);
                out.add(new BackupCandidate(
                        "media:" + kindPrefix + ":" + id,
                        itemUri,
                        name,
                        relPath == null ? "MediaStore" : relPath,
                        size,
                        modifiedSec,
                        true,
                        true));
            }
        }
    }

    static List<BackupCandidate> scanTreeRecursive(ContentResolver resolver, Uri treeUri, int maxFiles) {
        List<BackupCandidate> results = new ArrayList<>();
        String rootDocId = DocumentsContract.getTreeDocumentId(treeUri);
        Deque<String[]> queue = new ArrayDeque<>();
        queue.add(new String[] { rootDocId, "" });
        String[] projection = new String[] {
                DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                DocumentsContract.Document.COLUMN_MIME_TYPE,
                DocumentsContract.Document.COLUMN_SIZE,
                DocumentsContract.Document.COLUMN_LAST_MODIFIED,
                DocumentsContract.Document.COLUMN_FLAGS
        };
        while (!queue.isEmpty() && results.size() < maxFiles) {
            String[] pair = queue.poll();
            String parentDocId = pair[0];
            String relFolder = pair[1];
            Uri childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parentDocId);
            try (Cursor cursor = resolver.query(childrenUri, projection, null, null, null)) {
                if (cursor == null) continue;
                while (cursor.moveToNext() && results.size() < maxFiles) {
                    String docId = cursor.getString(0);
                    String name = cursor.getString(1);
                    String mime = cursor.getString(2);
                    long size = cursor.isNull(3) ? -1L : cursor.getLong(3);
                    long modifiedMs = cursor.isNull(4) ? 0L : cursor.getLong(4);
                    int flags = cursor.isNull(5) ? 0 : cursor.getInt(5);
                    if (docId == null || name == null || name.isEmpty()) continue;
                    if (DocumentsContract.Document.MIME_TYPE_DIR.equals(mime)) {
                        String nextFolder = relFolder.isEmpty() ? name : relFolder + "/" + name;
                        queue.add(new String[] { docId, nextFolder });
                    } else if (size > 0) {
                        Uri docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, docId);
                        boolean canDelete = (flags & DocumentsContract.Document.FLAG_SUPPORTS_DELETE) != 0;
                        results.add(new BackupCandidate(
                                "saf:" + docUri.toString(),
                                docUri,
                                name,
                                relFolder.isEmpty() ? "Folder" : relFolder,
                                size,
                                modifiedMs,
                                false,
                                canDelete));
                    }
                }
            }
        }
        Collections.sort(results, new Comparator<BackupCandidate>() {
            @Override
            public int compare(BackupCandidate a, BackupCandidate b) {
                return Long.compare(b.modifiedKey, a.modifiedKey);
            }
        });
        return results;
    }

    static DownloadTarget openDownloadDestination(Context context, String filename) throws IOException {
        String safeName = sanitizeFilename(filename);
        String mimeType = guessMimeType(safeName);
        if (Build.VERSION.SDK_INT >= 29) {
            ContentResolver resolver = context.getContentResolver();
            ContentValues values = new ContentValues();
            values.put(MediaStore.Downloads.DISPLAY_NAME, safeName);
            values.put(MediaStore.Downloads.MIME_TYPE, mimeType);
            values.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/TeamyMover");
            values.put(MediaStore.Downloads.IS_PENDING, 1);
            Uri uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
            if (uri == null) {
                throw new IOException("Could not create entry in Android Downloads.");
            }
            OutputStream out = resolver.openOutputStream(uri, "w");
            if (out == null) {
                resolver.delete(uri, null, null);
                throw new IOException("Could not open Android Downloads output stream.");
            }
            return new DownloadTarget(out, "Downloads/TeamyMover/" + safeName, uri, mimeType);
        }
        File dir = context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS);
        if (dir == null) {
            dir = new File(context.getFilesDir(), "downloads");
        }
        if (!dir.exists() && !dir.mkdirs()) {
            throw new IOException("Could not create local downloads directory.");
        }
        File target = uniqueFile(dir, safeName);
        return new DownloadTarget(new FileOutputStream(target), target.getAbsolutePath(), Uri.fromFile(target), mimeType);
    }

    static void finalizeDownload(Context context, DownloadTarget target, boolean success) {
        if (target == null || target.mediaUri == null || Build.VERSION.SDK_INT < 29) return;
        ContentResolver resolver = context.getContentResolver();
        if (success) {
            ContentValues done = new ContentValues();
            done.put(MediaStore.Downloads.IS_PENDING, 0);
            resolver.update(target.mediaUri, done, null, null);
        } else {
            resolver.delete(target.mediaUri, null, null);
        }
    }

    private static File uniqueFile(File dir, String name) {
        File direct = new File(dir, name);
        if (!direct.exists()) return direct;
        int dot = name.lastIndexOf('.');
        String stem = dot > 0 ? name.substring(0, dot) : name;
        String ext = dot > 0 ? name.substring(dot) : "";
        for (int i = 2; i < 10000; i++) {
            File candidate = new File(dir, stem + " (" + i + ")" + ext);
            if (!candidate.exists()) return candidate;
        }
        return new File(dir, System.currentTimeMillis() + "-" + name);
    }

    private static String sanitizeFilename(String raw) {
        if (raw == null || raw.trim().isEmpty()) return "download.bin";
        String cleaned = raw.trim().replace('/', '_').replace('\\', '_').replace(':', '_');
        if (cleaned.equals(".") || cleaned.equals("..")) return "download.bin";
        return cleaned;
    }
}
