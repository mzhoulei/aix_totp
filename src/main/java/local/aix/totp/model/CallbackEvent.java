package local.aix.totp.model;

public record CallbackEvent(
        long id,
        String eventType,
        String idempotencyKey,
        String platformInstanceId,
        String platformOrderNo,
        String platformUserNo,
        String status,
        String payloadJson,
        String responseJson,
        String errorMessage,
        long createdAt,
        long updatedAt
) {
}
