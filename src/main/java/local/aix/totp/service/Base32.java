package local.aix.totp.service;

import java.io.ByteArrayOutputStream;
import java.util.Locale;

/** RFC 4648 Base32 codec (not a cryptographic primitive). */
public final class Base32 {
    private static final String ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    private Base32() {
    }

    public static String encode(byte[] data) {
        if (data == null || data.length == 0) {
            return "";
        }
        StringBuilder out = new StringBuilder((data.length * 8 + 4) / 5);
        int buffer = 0;
        int bits = 0;
        for (byte b : data) {
            buffer = (buffer << 8) | (b & 0xFF);
            bits += 8;
            while (bits >= 5) {
                bits -= 5;
                out.append(ALPHABET.charAt((buffer >> bits) & 0x1F));
            }
        }
        if (bits > 0) {
            out.append(ALPHABET.charAt((buffer << (5 - bits)) & 0x1F));
        }
        return out.toString();
    }

    public static byte[] decode(String input) {
        if (input == null) {
            throw new IllegalArgumentException("Base32 密钥不能为空");
        }
        String cleaned = input.toUpperCase(Locale.ROOT).replaceAll("[\\s\\-]", "");
        int end = cleaned.length();
        while (end > 0 && cleaned.charAt(end - 1) == '=') {
            end--;
        }
        String data = cleaned.substring(0, end);
        if (data.isEmpty()) {
            throw new IllegalArgumentException("Base32 密钥不能为空");
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(data.length() * 5 / 8 + 1);
        int buffer = 0;
        int bits = 0;
        for (int i = 0; i < data.length(); i++) {
            int index = ALPHABET.indexOf(data.charAt(i));
            if (index < 0) {
                throw new IllegalArgumentException("Base32 密钥包含非法字符: " + data.charAt(i));
            }
            buffer = (buffer << 5) | index;
            bits += 5;
            if (bits >= 8) {
                bits -= 8;
                out.write((buffer >> bits) & 0xFF);
            }
        }
        byte[] result = out.toByteArray();
        if (result.length < 10) {
            throw new IllegalArgumentException("TOTP 密钥至少需要 10 字节（80 位）");
        }
        return result;
    }
}
