package app.teamy.mover;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** App-local connection settings. Remembered bearer tokens are Keystore-sealed to their HTTPS origin. */
final class ConnectionStore {
    private static final String PREFS = "mover_connection";
    private static final String ORIGIN = "origin";
    private static final String SEALED = "sealed";
    private static final String IV = "iv";
    private static final String LOCAL_TREE = "local_tree_uri";
    private static final String BACKUP_TREE = "backup_tree_uri";
    private static final String BACKUP_MODE = "backup_source_mode";
    private static final String ALIAS = "app.teamy.mover.transfer-credential.v1";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";

    private final SharedPreferences preferences;

    ConnectionStore(Context context) {
        preferences = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    String address() {
        return preferences.getString(ORIGIN, "");
    }

    void saveAddress(String origin) {
        if (!origin.equals(address())) {
            preferences.edit().putString(ORIGIN, origin).remove(SEALED).remove(IV).commit();
        }
    }

    String localTreeUri() {
        return preferences.getString(LOCAL_TREE, "");
    }

    void saveLocalTreeUri(String uri) {
        preferences.edit().putString(LOCAL_TREE, uri == null ? "" : uri).commit();
    }

    String backupTreeUri() {
        return preferences.getString(BACKUP_TREE, "");
    }

    void saveBackupTreeUri(String uri) {
        preferences.edit().putString(BACKUP_TREE, uri == null ? "" : uri).commit();
    }

    String backupSourceMode() {
        return preferences.getString(BACKUP_MODE, "camera-roll");
    }

    void saveBackupSourceMode(String mode) {
        preferences.edit().putString(BACKUP_MODE, mode == null ? "camera-roll" : mode).commit();
    }

    String token(String origin) {
        if (!origin.equals(address())) return "";
        String sealed = preferences.getString(SEALED, "");
        String iv = preferences.getString(IV, "");
        if (sealed.isEmpty() || iv.isEmpty()) return "";
        try {
            SecretKey key = key(false);
            if (key == null) return "";
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, Base64.decode(iv, Base64.NO_WRAP)));
            cipher.updateAAD(origin.getBytes(StandardCharsets.UTF_8));
            String token = new String(cipher.doFinal(Base64.decode(sealed, Base64.NO_WRAP)), StandardCharsets.US_ASCII);
            return token.matches("[0-9A-Fa-f]{64}") ? token : "";
        } catch (GeneralSecurityException | IOException | IllegalArgumentException unavailable) {
            return "";
        }
    }

    boolean saveToken(String origin, String token) {
        if (!origin.equals(address()) || !token.matches("[0-9A-Fa-f]{64}")) return false;
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, key(true));
            cipher.updateAAD(origin.getBytes(StandardCharsets.UTF_8));
            return preferences.edit()
                    .putString(IV, Base64.encodeToString(cipher.getIV(), Base64.NO_WRAP))
                    .putString(SEALED, Base64.encodeToString(
                            cipher.doFinal(token.getBytes(StandardCharsets.US_ASCII)), Base64.NO_WRAP))
                    .commit();
        } catch (GeneralSecurityException | IOException unavailable) {
            forgetToken();
            return false;
        }
    }

    void forgetToken() {
        preferences.edit().remove(SEALED).remove(IV).commit();
    }

    void forgetConnection() {
        preferences.edit().remove(ORIGIN).remove(SEALED).remove(IV).commit();
        try {
            keyStore().deleteEntry(ALIAS);
        } catch (GeneralSecurityException | IOException unavailable) {
            // Credential entry already absent.
        }
    }

    private static KeyStore keyStore() throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        return store;
    }

    private static SecretKey key(boolean create) throws GeneralSecurityException, IOException {
        SecretKey existing = (SecretKey) keyStore().getKey(ALIAS, null);
        if (existing != null || !create) return existing;
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(
                ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build());
        return generator.generateKey();
    }
}
