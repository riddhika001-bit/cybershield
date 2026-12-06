package service;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/**
 * Lightweight zero-dependency file persistence helper (line-oriented Base64-safe records).
 * Ensures real users, monitored websites, blocklists, config, and logs survive server restarts.
 */
public final class DataStore {

    private DataStore() {}

    public static Path resolveDefaultDataDir() {
        String env = System.getenv("CYBERSHIELD_DATA_DIR");
        if (env != null && !env.isBlank()) {
            return Paths.get(env.trim()).toAbsolutePath().normalize();
        }
        if (Files.isDirectory(Paths.get("CyberShield"))) {
            return Paths.get("CyberShield", "data").toAbsolutePath().normalize();
        }
        return Paths.get("data").toAbsolutePath().normalize();
    }

    public static String enc(String raw) {
        if (raw == null) return "";
        return Base64.getUrlEncoder().withoutPadding().encodeToString(raw.getBytes(StandardCharsets.UTF_8));
    }

    public static String dec(String encoded) {
        if (encoded == null || encoded.isEmpty()) return "";
        return new String(Base64.getUrlDecoder().decode(encoded), StandardCharsets.UTF_8);
    }

    public static List<String> readLines(Path file) {
        if (file == null || !Files.isRegularFile(file)) return List.of();
        try {
            return Files.readAllLines(file, StandardCharsets.UTF_8);
        } catch (IOException e) {
            return List.of();
        }
    }

    public static void writeLines(Path file, List<String> lines) {
        if (file == null) return;
        try {
            Path parent = file.getParent();
            if (parent != null) Files.createDirectories(parent);
            Files.write(file, lines, StandardCharsets.UTF_8);
        } catch (IOException ignored) {
            // keep running in memory if disk write fails
        }
    }

    public static void appendLine(Path file, String line) {
        if (file == null) return;
        try {
            Path parent = file.getParent();
            if (parent != null) Files.createDirectories(parent);
            List<String> single = new ArrayList<>(1);
            single.add(line);
            Files.write(file, single, StandardCharsets.UTF_8,
                    java.nio.file.StandardOpenOption.CREATE,
                    java.nio.file.StandardOpenOption.APPEND);
        } catch (IOException ignored) {
            // keep running in memory
        }
    }
}
