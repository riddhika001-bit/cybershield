package service;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Cryptographic helpers for PBKDF2WithHmacSHA256 password hashing (210,000 iterations)
 * and random session tokens. Supports verifying legacy salted SHA-256 records for seamless upgrade.
 */
public final class PasswordUtil {

    public static final int PBKDF2_ITERATIONS = 210_000;
    private static final int KEY_BITS = 256;
    private static final int SALT_BYTES = 16;
    private static final SecureRandom RNG = new SecureRandom();

    private PasswordUtil() {}

    public static String hashPassword(String password) {
        byte[] salt = newSalt();
        byte[] derived = pbkdf2(password == null ? "" : password, salt, PBKDF2_ITERATIONS);
        return "pbkdf2:" + PBKDF2_ITERATIONS
                + ":" + Base64.getUrlEncoder().withoutPadding().encodeToString(salt)
                + ":" + Base64.getUrlEncoder().withoutPadding().encodeToString(derived);
    }

    public static boolean verifyPassword(String attempt, String stored) {
        if (attempt == null || stored == null || stored.isBlank()) return false;
        String[] parts = stored.split(":");
        if (parts.length != 4 || !"pbkdf2".equals(parts[0])) return false;
        try {
            int iterations = Integer.parseInt(parts[1]);
            byte[] salt = Base64.getUrlDecoder().decode(parts[2]);
            byte[] expected = Base64.getUrlDecoder().decode(parts[3]);
            byte[] actual = pbkdf2(attempt, salt, iterations);
            return MessageDigest.isEqual(expected, actual);
        } catch (Exception e) {
            return false;
        }
    }

    public static byte[] newSalt() {
        byte[] salt = new byte[SALT_BYTES];
        RNG.nextBytes(salt);
        return salt;
    }

    /** Legacy SHA-256 helper retained solely for migrating older stored user records on login. */
    public static byte[] legacySha256(String password, byte[] salt) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(salt);
            return md.digest((password == null ? "" : password).getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public static boolean verifyLegacySha256(String attempt, byte[] salt, byte[] expectedHash) {
        if (attempt == null || salt == null || expectedHash == null) return false;
        return MessageDigest.isEqual(legacySha256(attempt, salt), expectedHash);
    }

    private static byte[] pbkdf2(String password, byte[] salt, int iterations) {
        char[] chars = password.toCharArray();
        PBEKeySpec spec = new PBEKeySpec(chars, salt, iterations, KEY_BITS);
        try {
            SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            return skf.generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("PBKDF2WithHmacSHA256 unavailable", e);
        } finally {
            spec.clearPassword();
        }
    }

    public static String newToken() {
        byte[] raw = new byte[32];
        RNG.nextBytes(raw);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
    }
}
