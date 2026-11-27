package x.y;

import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.io.File;
import java.net.ServerSocket;
import java.net.Socket;

/* TCP:2323 <-> rootd line-protocol.
 *
 * v1 (ampservice-domain sh daemon, builtins only): write `!cmd\n` at
 * shm@0; the daemon evals it, output lands on /dev/amp/o + `END`.
 *
 * v2 (dumpstate-domain daemon, full toolbox): once libfire's plant has
 * rooted a child and spawned `sh /dev/amp/shm_dbg` (marker /dev/amp/v2ok),
 * stream `(cmd)>/dev/amp/o2 2>&1` + `echo END>>/dev/amp/o2` lines into
 * shm_dbg and read /dev/amp/o2 until END. */
public class P {
    static RandomAccessFile shm;
    static FileOutputStream dbg;

    static byte[] awaitEnd(String path) {
        byte[] buf = new byte[8192];
        int tail = 0;
        long t0 = System.currentTimeMillis();
        for (;;) {
            try {
                RandomAccessFile o = new RandomAccessFile(path, "r");
                int avail = (int) o.length();
                if (avail > tail) {
                    o.seek(tail);
                    int r = o.read(buf, tail, Math.min(avail - tail, buf.length - tail));
                    if (r > 0) tail += r;
                }
                o.close();
            } catch (Throwable t) {}
            for (int i = tail - 1; i >= 0; i--) {
                if ((i == 0 || buf[i - 1] == '\n') && i + 3 < tail
                        && buf[i] == 'E' && buf[i + 1] == 'N' && buf[i + 2] == 'D') {
                    byte[] out = new byte[i];
                    System.arraycopy(buf, 0, out, 0, i);
                    return out;
                }
            }
            if (System.currentTimeMillis() - t0 > 15000)
                return (new String(buf, 0, tail) + "timeout\n").getBytes();
            try { Thread.sleep(100); } catch (Throwable t) {}
        }
    }

    static synchronized byte[] exec(String cmd) {
        try {
            if (new File("/dev/amp/v2ok").exists()) {
                if (dbg == null) dbg = new FileOutputStream("/dev/amp/shm_dbg");
                dbg.write(("(" + cmd + ")>/dev/amp/o2 2>&1;echo END>>/dev/amp/o2\n").getBytes());
                dbg.flush();
                return awaitEnd("/dev/amp/o2");
            }
            shm.seek(0);
            shm.write(("!" + cmd + "\n").getBytes());
            /* wait for the daemon to consume the command line */
            for (int i = 0; i < 150; i++) {
                shm.seek(0);
                int b = shm.read();
                if (b != '!') break;
                Thread.sleep(100);
            }
            return awaitEnd("/dev/amp/o");
        } catch (Throwable t) {
            return ("err " + t + "\n").getBytes();
        }
    }

    public static void start() {
        try {
            shm = new RandomAccessFile("/dev/amp/shm", "rw");
            ServerSocket ss = new ServerSocket(2323);
            for (;;) {
                final Socket s = ss.accept();
                new Thread(new Runnable() {
                    public void run() { relay(s); }
                }).start();
            }
        } catch (Throwable t) {}
    }

    static void relay(Socket s) {
        try {
            InputStream in = s.getInputStream();
            OutputStream out = s.getOutputStream();
            out.write("rootd ready\n".getBytes());
            byte[] b = new byte[4096];
            String line = "";
            for (;;) {
                int n = in.read(b);
                if (n < 0) break;
                for (int i = 0; i < n; i++) {
                    if (b[i] == '\n') {
                        if (line.length() > 0) {
                            out.write(exec(line));
                            out.flush();
                        }
                        line = "";
                    } else line += (char) b[i];
                }
            }
            s.close();
        } catch (Throwable t) {}
    }
}
