package dev.keybox;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Integration tests that upload a keybox.xml to a connected Android device via adb.
 *
 * <p>Environment variables:
 * <ul>
 *   <li>{@code ADB} — adb executable (default {@code adb}).</li>
 *   <li>{@code ANDROID_SERIAL} — target device serial (otherwise first authorized device).</li>
 *   <li>{@code KEYBOX_XML} — local keybox.xml to upload (required for the upload test).</li>
 *   <li>{@code DEVICE_KEYBOX_PATH} — remote destination (default {@code /data/adb/tricky_store/keybox.xml}).</li>
 *   <li>{@code SU_BIN} — root helper (default {@code su}).</li>
 *   <li>{@code RUN_ADB_UPLOAD_TEST=true} — required to actually push/write on the device.</li>
 * </ul>
 */
class AdbKeyboxUploadTest {

    private static final String DEFAULT_REMOTE = "/data/adb/tricky_store/keybox.xml";
    private static final String TMP_REMOTE = "/data/local/tmp/keybox-sentinel-upload.xml";

    record ExecResult(int code, String stdout, String stderr) {
        String all() {
            return stdout + "\n" + stderr;
        }
    }

    private static String env(String key, String def) {
        String v = System.getenv(key);
        return (v == null || v.isBlank()) ? def : v;
    }

    private static String adb() {
        return env("ADB", "adb");
    }

    private static String suBin() {
        return env("SU_BIN", "su");
    }

    private static ExecResult run(long timeoutSeconds, List<String> cmd) throws Exception {
        Path outFile = Files.createTempFile("keybox-sentinel-exec", ".log");
        try {
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.redirectErrorStream(true);
            pb.redirectOutput(outFile.toFile());
            Process p;
            try {
                p = pb.start();
            } catch (IOException e) {
                return new ExecResult(127, "", e.getMessage() == null ? e.toString() : e.getMessage());
            }
            p.getOutputStream().close();
            boolean done = p.waitFor(timeoutSeconds, TimeUnit.SECONDS);
            if (!done) {
                p.destroyForcibly();
                return new ExecResult(124, "", "timeout after " + timeoutSeconds + "s");
            }
            return new ExecResult(p.exitValue(), Files.readString(outFile, StandardCharsets.UTF_8), "");
        } finally {
            Files.deleteIfExists(outFile);
        }
    }

    private static List<String> adbCmd(String serial, String... args) {
        List<String> cmd = new ArrayList<>();
        cmd.add(adb());
        if (serial != null && !serial.isBlank()) {
            cmd.add("-s");
            cmd.add(serial);
        }
        cmd.addAll(List.of(args));
        return cmd;
    }

    private static boolean adbResponds() throws Exception {
        ExecResult r = run(10, List.of(adb(), "version"));
        return r.code() == 0;
    }

    private static String resolveSerial() throws Exception {
        String configured = System.getenv("ANDROID_SERIAL");
        if (configured != null && !configured.isBlank()) {
            return configured.trim();
        }
        ExecResult r = run(15, List.of(adb(), "devices"));
        if (r.code() != 0) {
            return null;
        }
        for (String line : r.stdout().split("\\R")) {
            line = line.trim();
            if (line.isEmpty() || line.startsWith("List of devices") || line.startsWith("adb ")) {
                continue;
            }
            String[] parts = line.split("\\s+");
            if (parts.length >= 2 && "device".equals(parts[1])) {
                return parts[0];
            }
        }
        return null;
    }

    private static Path keyboxPath() {
        String p = System.getProperty("keybox.xml");
        if (p == null || p.isBlank()) {
            p = System.getenv("KEYBOX_XML");
        }
        return (p == null || p.isBlank()) ? null : Paths.get(p);
    }

    private static String sha256(Path p) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] digest = md.digest(Files.readAllBytes(p));
        StringBuilder sb = new StringBuilder();
        for (byte b : digest) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    private static String shq(String s) {
        return "'" + s.replace("'", "'\\''") + "'";
    }

    @Test
    void adbAvailableAndDeviceConnected() throws Exception {
        assumeTrue(adbResponds(), "adb not available (install adb or set ADB=/path/to/adb)");
        String serial = resolveSerial();
        assumeTrue(serial != null, "no authorized device found in `adb devices`");
        ExecResult state = run(15, adbCmd(serial, "get-state"));
        assertEquals(0, state.code(), "adb get-state failed: " + state.all());
        assertEquals("device", state.stdout().trim());
    }

    @Test
    @EnabledIfEnvironmentVariable(named = "RUN_ADB_UPLOAD_TEST", matches = "true")
    void uploadsKeyboxAndVerifiesChecksum() throws Exception {
        assumeTrue(adbResponds(), "adb not available (install adb or set ADB=/path/to/adb)");
        String serial = resolveSerial();
        assumeTrue(serial != null, "no authorized device found in `adb devices`");

        Path keybox = keyboxPath();
        assumeTrue(keybox != null && Files.isRegularFile(keybox), "KEYBOX_XML not set or file missing: " + keybox);
        String xml = Files.readString(keybox, StandardCharsets.UTF_8);
        assertTrue(xml.contains("<AndroidAttestation"), "not a keybox.xml (missing AndroidAttestation): " + keybox);

        String remote = env("DEVICE_KEYBOX_PATH", DEFAULT_REMOTE);
        String localSha = sha256(keybox);

        ExecResult push = run(60, adbCmd(serial, "push", keybox.toString(), TMP_REMOTE));
        assertEquals(0, push.code(), "adb push failed: " + push.all());

        String remoteDir = remote.contains("/") ? remote.substring(0, remote.lastIndexOf('/')) : ".";
        String script = "set -e"
                + "; mkdir -p " + shq(remoteDir)
                + "; if [ -f " + shq(remote) + " ] && [ ! -f " + shq(remote + ".bak") + " ]; then cp "
                + shq(remote) + " " + shq(remote + ".bak") + "; fi"
                + "; cp " + shq(TMP_REMOTE) + " " + shq(remote)
                + "; chown root:root " + shq(remote)
                + "; chmod 644 " + shq(remote)
                + "; rm -f " + shq(TMP_REMOTE);

        ExecResult install = run(60, adbCmd(serial, "shell", suBin() + " -c " + shq(script)));
        assertEquals(0, install.code(), "su install failed: " + install.all());

        ExecResult sha = run(30, adbCmd(serial, "shell", suBin() + " -c " + shq("sha256sum " + shq(remote))));
        assertEquals(0, sha.code(), "device sha256sum failed: " + sha.all());
        String remoteSha = sha.stdout().trim().split("\\s+")[0];
        assertEquals(localSha, remoteSha, "device keybox checksum differs after upload");

        ExecResult size = run(30, adbCmd(serial, "shell", suBin() + " -c " + shq("wc -c " + shq(remote))));
        assertEquals(0, size.code(), "device wc failed: " + size.all());
    }
}
