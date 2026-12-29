package hev.htproxy;

/**
 * JNI binding for the hev-socks5-tunnel native library.
 *
 * The native library (libhev-socks5-tunnel.so) ships inside the
 * hev-socks5-tunnel.aar release asset. This app downloads the AAR at first run,
 * extracts the .so for the current ABI and loads it with System.load(path).
 * When the library loads, its JNI_OnLoad registers the natives below to this
 * exact class/package (PKGNAME=hev/htproxy, CLSNAME=TProxyService in
 * src/hev-jni.c) — so this class must keep its name, package and method
 * signatures exactly as upstream. Do not rename or repackage.
 *
 * Unlike the upstream class, there is no static System.loadLibrary block here:
 * the .so is loaded from an absolute path at runtime by CoreLauncher before
 * any of these methods are called.
 */
public final class TProxyService {
    private TProxyService() {
    }

    /**
     * Start the socks5 tunnel, bridging the given TUN file descriptor to a
     * local SOCKS5 server. Non-blocking: spawns a worker thread and returns.
     *
     * @param config_path path to the hev YAML config file
     * @param fd          the TUN file descriptor from VpnService.Builder.establish()
     * @return true if the worker thread was started successfully
     */
    public static native boolean TProxyStartService(String config_path, int fd);

    /** Stop the tunnel, joining the worker thread. */
    public static native boolean TProxyStopService();

    /** Whether the tunnel worker thread is currently running. */
    public static native boolean TProxyIsRunning();

    /** Traffic stats: [tx_packets, tx_bytes, rx_packets, rx_bytes]. */
    public static native long[] TProxyGetStats();
}
