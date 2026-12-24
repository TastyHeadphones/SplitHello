package app.splithello;

import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.provider.MediaStore;
import android.provider.Settings;
import java.io.ByteArrayInputStream;
import java.io.OutputStream;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;

/** The one-time certificate setup, as far as Android lets an app take it. */
public final class Setup {
    private static final String FILE = "SplitHello.crt";

    private Setup() {}

    /** Whether the owner installed the certificate. */
    public static boolean trusted(Context context, byte[] der) throws Exception {
        Certificate certificate =
                CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(der));
        KeyStore store = KeyStore.getInstance("AndroidCAStore");
        store.load(null, null);
        return store.getCertificateAlias(certificate) != null;
    }

    /** Saves the certificate to Downloads and opens the settings, whose search finds the rest. */
    public static boolean open(Context context, byte[] der) throws Exception {
        ContentResolver files = context.getContentResolver();
        Uri downloads = MediaStore.Downloads.EXTERNAL_CONTENT_URI;
        // An app sees only its own files here, so this is an earlier copy.
        files.delete(downloads, MediaStore.MediaColumns.DISPLAY_NAME + "=?", new String[] {FILE});
        ContentValues values = new ContentValues();
        values.put(MediaStore.MediaColumns.DISPLAY_NAME, FILE);
        values.put(MediaStore.MediaColumns.MIME_TYPE, "application/x-x509-ca-cert");
        Uri file = files.insert(downloads, values);
        if (file == null) {
            return false;
        }
        try (OutputStream out = files.openOutputStream(file)) {
            out.write(der);
        }
        context.startActivity(new Intent(Settings.ACTION_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        return true;
    }
}
