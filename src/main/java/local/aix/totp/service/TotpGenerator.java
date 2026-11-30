package local.aix.totp.service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Locale;

/** RFC 6238 TOTP using the JDK's standard HMAC implementation. */
public final class TotpGenerator {
    private TotpGenerator() {
    }

    public record Code(String value, long expiresAt, int remainingSeconds) {
    }

    public static Code generate(byte[] secret, String algorithm, int digits, int periodSeconds, long nowMs) {
        long counter = Math.floorDiv(nowMs, periodSeconds * 1000L);
        byte[] message = new byte[8];
        for (int i = 7; i >= 0; i--) {
            message[i] = (byte) (counter & 0xFFL);
            counter >>>= 8;
        }
        byte[] hash = hmac(secret, algorithm, message);
        int offset = hash[hash.length - 1] & 0x0F;
        int binary = ((hash[offset] & 0x7F) << 24)
                | ((hash[offset + 1] & 0xFF) << 16)
                | ((hash[offset + 2] & 0xFF) << 8)
                | (hash[offset + 3] & 0xFF);
        int modulus = 1;
        for (int i = 0; i < digits; i++) {
            modulus *= 10;
        }
        String value = String.format(Locale.ROOT, "%0" + digits + "d", binary % modulus);
        long stepMs = periodSeconds * 1000L;
        long remainingMs = stepMs - Math.floorMod(nowMs, stepMs);
        return new Code(value, nowMs + remainingMs, (int) (remainingMs / 1000L));
    }

    private static byte[] hmac(byte[] secret, String algorithm, byte[] message) {
        String jcaName = "Hmac" + algorithm.replace("-", "");
        try {
            Mac mac = Mac.getInstance(jcaName);
            mac.init(new SecretKeySpec(secret, jcaName));
            return mac.doFinal(message);
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("不支持的 TOTP 算法: " + algorithm, e);
        }
    }

    public static String normalizeAlgorithm(String value) {
        if (value == null || value.isBlank()) {
            return "SHA1";
        }
        String normalized = value.trim().toUpperCase(Locale.ROOT).replace("-", "");
        if (!normalized.equals("SHA1") && !normalized.equals("SHA256") && !normalized.equals("SHA512")) {
            throw new IllegalArgumentException("仅支持 SHA1 / SHA256 / SHA512 算法");
        }
        return normalized;
    }

    public static int normalizeDigits(Integer value) {
        int digits = value == null ? 6 : value;
        if (digits < 6 || digits > 10) {
            throw new IllegalArgumentException("digits 必须在 6 到 10 之间");
        }
        return digits;
    }

    public static int normalizePeriod(Integer value) {
        int period = value == null ? 30 : value;
        if (period < 10 || period > 300) {
            throw new IllegalArgumentException("period 必须在 10 到 300 秒之间");
        }
        return period;
    }
}
