package local.aix.totp.model;

import java.math.BigDecimal;

public record Instance(
        long id,
        String platformOrderNo,
        String platformOrderId,
        String platformInstanceId,
        String platformUserNo,
        String appId,
        String appName,
        String instanceName,
        String userInfoJson,
        BigDecimal amount,
        Long expireTime,
        String status,
        long createdAt,
        long updatedAt
) {
    public boolean isActive() {
        return "ACTIVE".equals(status);
    }

    public boolean isPending() {
        return "PENDING_PROVISION".equals(status);
    }

    public boolean isDeactivated() {
        return "DEACTIVATED".equals(status);
    }
}
