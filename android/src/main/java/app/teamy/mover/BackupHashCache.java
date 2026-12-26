package app.teamy.mover;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;

/**
 * On-device SQLite hash cache mapping {@code (cache_key, size_bytes, modified_key)} to
 * {@code (file_sha256, media_payload_hash)} so repeated photo backup scans avoid re-hashing
 * unchanged photos.
 */
final class BackupHashCache extends SQLiteOpenHelper {
    private static final String DB_NAME = "teamy_mover_backup_cache.db";
    private static final int DB_VERSION = 1;
    private static final String TABLE = "file_hashes";

    BackupHashCache(Context context) {
        super(context, DB_NAME, null, DB_VERSION);
    }

    @Override
    public void onCreate(SQLiteDatabase db) {
        db.execSQL("CREATE TABLE " + TABLE + " ("
                + "cache_key TEXT PRIMARY KEY NOT NULL, "
                + "size_bytes INTEGER NOT NULL, "
                + "modified_key INTEGER NOT NULL, "
                + "file_sha256 TEXT NOT NULL, "
                + "media_payload_hash TEXT NOT NULL, "
                + "jpeg_payload INTEGER NOT NULL"
                + ")");
    }

    @Override
    public void onUpgrade(SQLiteDatabase db, int oldVersion, int newVersion) {
        db.execSQL("DROP TABLE IF EXISTS " + TABLE);
        onCreate(db);
    }

    synchronized MediaPayloadHash.HashBundle lookup(String cacheKey, long sizeBytes, long modifiedKey) {
        if (cacheKey == null || cacheKey.isEmpty() || sizeBytes < 0) return null;
        SQLiteDatabase db = getReadableDatabase();
        try (Cursor c = db.query(
                TABLE,
                new String[] { "size_bytes", "modified_key", "file_sha256", "media_payload_hash", "jpeg_payload" },
                "cache_key = ?",
                new String[] { cacheKey },
                null,
                null,
                null)) {
            if (c != null && c.moveToFirst()) {
                long cachedSize = c.getLong(0);
                long cachedMod = c.getLong(1);
                if (cachedSize == sizeBytes && cachedMod == modifiedKey) {
                    return new MediaPayloadHash.HashBundle(
                            c.getString(2),
                            c.getString(3),
                            cachedSize,
                            c.getInt(4) != 0);
                }
            }
        }
        return null;
    }

    synchronized void put(String cacheKey, long sizeBytes, long modifiedKey, MediaPayloadHash.HashBundle bundle) {
        if (cacheKey == null || cacheKey.isEmpty() || bundle == null) return;
        SQLiteDatabase db = getWritableDatabase();
        ContentValues values = new ContentValues();
        values.put("cache_key", cacheKey);
        values.put("size_bytes", sizeBytes);
        values.put("modified_key", modifiedKey);
        values.put("file_sha256", bundle.fileSha256);
        values.put("media_payload_hash", bundle.mediaPayloadHash);
        values.put("jpeg_payload", bundle.jpegPayload ? 1 : 0);
        db.insertWithOnConflict(TABLE, null, values, SQLiteDatabase.CONFLICT_REPLACE);
    }

    synchronized int cachedCount() {
        SQLiteDatabase db = getReadableDatabase();
        try (Cursor c = db.rawQuery("SELECT COUNT(*) FROM " + TABLE, null)) {
            if (c != null && c.moveToFirst()) {
                return c.getInt(0);
            }
        }
        return 0;
    }
}
