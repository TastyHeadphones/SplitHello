package app.splithello;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.drawable.Icon;
import android.os.Build;
import android.os.IBinder;
import android.util.Log;

/**
 * The notification that shows the VPN is on, and turns it off. It has a service
 * of its own: Android starts this one again when it ended the process, and
 * would forget a VPN's, leaving its notification behind.
 */
public final class Status extends Service {
    private static final String CHANNEL = "status";
    private static final int ID = 1;

    /** Shows it until the service is stopped. Without the owner's permission Android hides it. */
    static void start(Context context) {
        try {
            context.startForegroundService(new Intent(context, Status.class).setAction(Intent.ACTION_RUN));
        } catch (RuntimeException e) {
            // The VPN works without it.
            Log.w("SplitHello", "no status notification", e);
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int id) {
        try {
            Notification shown = notification(this);
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(ID, shown, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED);
            } else {
                startForeground(ID, shown);
            }
            if (intent == null) {
                // Started again after the process ended, and the VPN with it.
                startService(new Intent(this, Tunnel.class));
            }
        } catch (RuntimeException e) {
            Log.w("SplitHello", "the status did not start", e);
            stopSelf();
            return START_NOT_STICKY;
        }
        return START_STICKY;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    private static Notification notification(Context context) {
        NotificationChannel channel =
                new NotificationChannel(CHANNEL, "Status", NotificationManager.IMPORTANCE_LOW);
        channel.setShowBadge(false);
        context.getSystemService(NotificationManager.class).createNotificationChannel(channel);
        Intent off = new Intent(context, Tunnel.class).setAction(Tunnel.STOP);
        Icon icon = icon();
        Notification.Builder builder = new Notification.Builder(context, CHANNEL)
                .setSmallIcon(icon)
                .setColor(Color.rgb(0x0b, 0x7a, 0x5b))
                .setContentTitle("SplitHello is on")
                .setContentText("Tap to open it")
                .setCategory(Notification.CATEGORY_SERVICE)
                .setVisibility(Notification.VISIBILITY_PUBLIC)
                .setOngoing(true)
                .setShowWhen(false)
                .addAction(new Notification.Action.Builder(
                                icon,
                                "Turn off",
                                PendingIntent.getService(context, 0, off, PendingIntent.FLAG_IMMUTABLE))
                        .build());
        if (Build.VERSION.SDK_INT >= 31) {
            builder.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE);
        }
        Intent app = context.getPackageManager().getLaunchIntentForPackage(context.getPackageName());
        if (app != null) {
            builder.setContentIntent(PendingIntent.getActivity(context, 0, app, PendingIntent.FLAG_IMMUTABLE));
        }
        return builder.build();
    }

    /** The app's bubble, cut in two (icons/status/on.svg). */
    private static Icon icon() {
        Bitmap bitmap = Bitmap.createBitmap(96, 96, Bitmap.Config.ARGB_8888);
        Canvas canvas = new Canvas(bitmap);
        canvas.scale(96 / 640f, 96 / 640f);
        canvas.translate(-200, -192);
        Path left = new Path();
        left.addArc(232, 200, 808, 776, 263, -108);
        left.lineTo(218, 783);
        left.quadTo(210, 828, 253, 818);
        left.lineTo(412, 755);
        left.arcTo(232, 200, 808, 776, 112, -15, false);
        left.close();
        Path right = new Path();
        right.addArc(232, 200, 808, 776, 277, 166);
        right.close();
        Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        paint.setColor(Color.WHITE);
        canvas.drawPath(left, paint);
        canvas.drawPath(right, paint);
        return Icon.createWithBitmap(bitmap);
    }
}
