package local.aix.totp.model;

public record AppSession(
        String tokenHash,
        String platformUserNo,
        Long instanceId,
        String role,
        String csrfToken,
        long expiresAt,
        long createdAt
) {
    public boolean isAdmin() {
        return "ADMIN".equals(role);
    }
}
