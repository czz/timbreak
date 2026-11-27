package x.y;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;

/* Launcher/trigger activity: any explicit start (am start, icon tap)
 * moves the app out of the stopped state so BOOT_COMPLETED is delivered
 * on subsequent boots, and fires the service immediately — used to run
 * the whole chain without a reboot. */
public class A extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        try {
            Intent i = new Intent(this, S.class);
            if (android.os.Build.VERSION.SDK_INT >= 26)
                startForegroundService(i);
            else startService(i);
        } catch (Throwable t) {}
        finish();
    }
}
