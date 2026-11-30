package local.aix.totp.model;

public record TotpAccount(
        long id,
        long instanceId,
        String uuid,
        String label,
        String issuer,
        byte[] iv,
        byte[] ciphertext,
        String algorithm,
        int digits,
        int period,
        long createdAt,
        long updatedAt
) {
}
