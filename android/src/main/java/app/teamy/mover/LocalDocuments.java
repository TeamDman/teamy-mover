package app.teamy.mover;

import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.DocumentsContract;
import android.provider.MediaStore;
import android.provider.OpenableColumns;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;

/** Zero-broad-permission Android file helpers backed by Storage Access Framework and MediaStore. */
final class LocalDocuments {
    static final class LocalItem {
        final Uri uri;
        final String documentId;
        final String name;
        final boolean isDir;
        final long size;

        LocalItem(Uri uri, String documentId, String name, boolean isDir, long size) {
            this.uri = uri;
            this.documentId = documentId;
            this.name = name;
            this.isDir = isDir;
            this.size = size;
        }
    }

    static final class DownloadTarget {
        final OutputStream stream;
        final String displayLocation;
        final Uri mediaUri;

        DownloadTarget(OutputStream stream, String displayLocation, Uri mediaUri) {
            this.stream = stream;
            this.displayLocation = displayLocation;
            this.mediaUri = mediaUri;
        }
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
        List<LocalItem> items = new ArrayList<>();
        Uri childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parentDocId);
        String[] projection = new String[] {
                DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                DocumentsContract.Document.COLUMN_MIME_TYPE,
                DocumentsContract.Document.COLUMN_SIZE
        };
        try (Cursor cursor = resolver.query(childrenUri, projection, null, null, null)) {
            if (cursor != null) {
                while (cursor.moveToNext()) {
                    String docId = cursor.getString(0);
                    String name = cursor.getString(1);
                    String mime = cursor.getString(2);
                    long size = cursor.isNull(3) ? -1L : cursor.getLong(3);
                    if (docId == null || name == null || name.isEmpty()) continue;
                    boolean isDir = DocumentsContract.Document.MIME_TYPE_DIR.equals(mime);
                    Uri docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, docId);
                    items.add(new LocalItem(docUri, docId, name, isDir, isDir ? 0L : size));
                }
            }
        }
        Collections.sort(items, new Comparator<LocalItem>() {
            @Override
            public int compare(LocalItem a, LocalItem b) {
                if (a.isDir != b.isDir) return a.isDir ? -1 : 1;
                return a.name.toLowerCase(Locale.ROOT).compareTo(b.name.toLowerCase(Locale.ROOT));
            }
        });
        return items;
    }

    static DownloadTarget openDownloadDestination(Context context, String filename) throws IOException {
        String safeName = sanitizeFilename(filename);
        if (Build.VERSION.SDK_INT >= 29) {
            ContentResolver resolver = context.getContentResolver();
            ContentValues values = new ContentValues();
            values.put(MediaStore.Downloads.DISPLAY_NAME, safeName);
            values.put(MediaStore.Downloads.MIME_TYPE, "application/octet-stream");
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
            return new DownloadTarget(out, "Downloads/TeamyMover/" + safeName, uri);
        }
        File dir = context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS);
        if (dir == null) {
            dir = new File(context.getFilesDir(), "downloads");
        }
        if (!dir.exists() && !dir.mkdirs()) {
            throw new IOException("Could not create local downloads directory.");
        }
        File target = uniqueFile(dir, safeName);
        return new DownloadTarget(new FileOutputStream(target), target.getAbsolutePath(), null);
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
