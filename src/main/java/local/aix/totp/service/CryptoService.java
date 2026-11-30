package local.aix.totp.service;

import local.aix.totp.config.AppProperties;
import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;

/** AES-256-GCM encryption for TOTP seeds stored in MySQL. */
@Service
public class CryptoService {
    private static final int IV_LENGTH = 12;
    private static final int TAG_BITS = 128;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final AppProperties props;

    public CryptoService(AppProperties props) {
        this.props = props;
    }

    public record Encrypted(byte[] iv, byte[] ciphertext) {
    }

    public Encrypted encrypt(byte[] plaintext) {
        try {
            byte[] iv = new byte[IV_LENGTH];
            RANDOM.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(props.getTotpKeyBytes(), "AES"),
                    new GCMParameterSpec(TAG_BITS, iv));
            return new Encrypted(iv, cipher.doFinal(plaintext));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("TOTP 密钥加密失败", e);
        }
    }

    public byte[] decrypt(byte[] iv, byte[] ciphertext) {
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(props.getTotpKeyBytes(), "AES"),
                    new GCMParameterSpec(TAG_BITS, iv));
            return cipher.doFinal(ciphertext);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("TOTP 密钥解密失败，请确认 TOTP_STORAGE_KEY 未变更", e);
        }
    }

    public static boolean constantEquals(byte[] left, byte[] right) {
        return MessageDigest.isEqual(left, right);
    }
}
