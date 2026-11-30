package local.aix.totp.service;

import com.fasterxml.jackson.databind.JsonNode;
import local.aix.totp.config.AppProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZonedDateTime;
import java.time.format.DateTimeParseException;

/** Tolerant expireTime parsing: the protocol does not fix one serialization format. */
@Service
public class ExpireTimeParser {
    private static final Logger log = LoggerFactory.getLogger(ExpireTimeParser.class);
    private static final long MILLIS_THRESHOLD = 100_000_000_000L;

    private final AppProperties props;

    public ExpireTimeParser(AppProperties props) {
        this.props = props;
    }

    /** Null / blank means "no expiry". Unparseable values are logged and treated as null. */
    public Long parse(JsonNode node) {
        if (node == null || node.isNull()) {
            return null;
        }
        try {
            String value = node.isNumber() ? node.asText() : node.asText().trim();
            if (value.isEmpty() || "null".equalsIgnoreCase(value)) {
                return null;
            }
            Long parsed = parseValue(value);
            if (parsed == null) {
                log.warn("无法识别的 expireTime，已按“无到期时间”处理: {}", value);
            }
            return parsed;
        } catch (RuntimeException e) {
            log.warn("解析 expireTime 失败，已按“无到期时间”处理: {}", e.getMessage());
            return null;
        }
    }

    private Long parseValue(String value) {
        if (value.matches("-?\\d+")) {
            long number = Long.parseLong(value);
            return Math.abs(number) >= MILLIS_THRESHOLD ? number : number * 1000L;
        }
        try {
            return Instant.parse(value).toEpochMilli();
        } catch (DateTimeParseException ignored) {
            // try next format
        }
        try {
            return OffsetDateTime.parse(value).toInstant().toEpochMilli();
        } catch (DateTimeParseException ignored) {
            // try next format
        }
        try {
            return ZonedDateTime.parse(value).toInstant().toEpochMilli();
        } catch (DateTimeParseException ignored) {
            // try next format
        }
        try {
            return LocalDateTime.parse(value).atZone(props.getZoneId()).toInstant().toEpochMilli();
        } catch (DateTimeParseException ignored) {
            // try next format
        }
        try {
            return LocalDateTime.parse(value.replace(' ', 'T'))
                    .atZone(props.getZoneId()).toInstant().toEpochMilli();
        } catch (DateTimeParseException ignored) {
            // try next format
        }
        try {
            return LocalDate.parse(value).atStartOfDay(props.getZoneId()).toInstant().toEpochMilli();
        } catch (DateTimeParseException ignored) {
            return null;
        }
    }
}
