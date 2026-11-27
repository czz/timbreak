package x.y;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.os.IBinder;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.util.zip.ZipFile;

public class S extends Service {
    private static boolean started;

    @Override
    public IBinder onBind(Intent i) { return null; }

    @Override
    public int onStartCommand(Intent i, int f, int id) {
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        nm.createNotificationChannel(new NotificationChannel("r", "r", NotificationManager.IMPORTANCE_MIN));
        Notification nt = new Notification.Builder(this, "r")
                .setContentTitle("r")
                .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
                .build();
        startForeground(1, nt);

        if (started) return START_STICKY;
        started = true;
        final Context app = getApplicationContext();
        new Thread(new Runnable() {
            public void run() { P.start(); }
        }).start();
        new Thread(new Runnable() {
            public void run() {
                try {
                    String lib = app.getApplicationInfo().nativeLibraryDir;
                    System.load(lib + "/libfire.so");
                    String log = Fire.go(lib, null, 0);
                    FileOutputStream f = new FileOutputStream(
                            new File(app.getFilesDir(), "fire.log"), true);
                    f.write((log + "\n===\n").getBytes());
                    f.close();
                } catch (Throwable t) {
                    try {
                        FileOutputStream f = new FileOutputStream(
                                new File(app.getFilesDir(), "fire.log"), true);
                        f.write(("ERR " + t + "\n").getBytes());
                        f.close();
                    } catch (Throwable t2) {}
                }
            }
        }).start();
        return START_STICKY;
    }
}
