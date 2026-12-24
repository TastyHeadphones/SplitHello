package app.splithello;

import android.app.PendingIntent;
import android.content.Intent;
import android.net.ProxyInfo;
import android.net.VpnService;
import android.system.OsConstants;
import android.os.ParcelFileDescriptor;
import java.io.File;
import java.io.IOException;
import java.util.Arrays;

/**
 * Runs the local proxy and makes it the system's HTTP proxy. No packets are
 * routed here: apps that ignore the proxy connect as before. The system holds
 * on to a VPN's process, which keeps the proxy alive behind other apps, and so
 * does the notification that shows it is on.
 */
public final class Tunnel extends VpnService {
    static final String STOP = "app.splithello.STOP";

    static {
        System.loadLibrary("nsh");
    }

    /** Starts the proxy with its files in {@code dir}: its port, 0 if it could not. */
    private static native int start(String dir);

    /** Whether the VPN came up. */
    private static native void started(boolean up);

    private static native void stop(String why);

    private ParcelFileDescriptor vpn;

    @Override
    public int onStartCommand(Intent intent, int flags, int id) {
        if (intent != null && STOP.equals(intent.getAction())) {
            close("");
            return START_NOT_STICKY;
        }
        // Without an intent the system starts it again, or keeps it always on.
        if (vpn == null && !open()) {
            close("The VPN did not start.");
            return START_NOT_STICKY;
        }
        started(true);
        Status.start(this);
        return START_STICKY;
    }

    private boolean open() {
        int port = start(new File(getNoBackupFilesDir(), "splithello").getPath());
        if (port == 0) {
            return false;
        }
        try {
            Builder builder = new Builder()
                    .setSession("SplitHello")
                    .addAddress("198.18.0.1", 32)
                    // A family without an address here would be blocked.
                    .allowFamily(OsConstants.AF_INET)
                    .allowFamily(OsConstants.AF_INET6)
                    .addDisallowedApplication(getPackageName())
                    .setMetered(false)
                    .setHttpProxy(ProxyInfo.buildDirectProxy("127.0.0.1", port, Arrays.asList(
                            "localhost", "127.0.0.1", "*.local", "10.*", "192.168.*")));
            Intent app = getPackageManager().getLaunchIntentForPackage(getPackageName());
            if (app != null) {
                builder.setConfigureIntent(PendingIntent.getActivity(this, 0, app, PendingIntent.FLAG_IMMUTABLE));
            }
            vpn = builder.establish();
        } catch (Exception e) {
            android.util.Log.e("SplitHello", "the VPN did not start", e);
        }
        return vpn != null;
    }

    private void close(String why) {
        if (vpn != null) {
            try {
                vpn.close();
            } catch (IOException e) {
                // It is gone either way.
            }
            vpn = null;
        }
        stop(why);
        stopService(new Intent(this, Status.class));
        stopSelf();
    }

    /** The user turned it off in the settings, or another VPN took its place. */
    @Override
    public void onRevoke() {
        close("The VPN was turned off outside SplitHello.");
    }

    @Override
    public void onDestroy() {
        if (vpn != null) {
            close("The VPN stopped by itself.");
        }
        super.onDestroy();
    }
}
