package local.aix.totp.security;

import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

@Service
public class SecurityAlertService {
    private static final Logger log = LoggerFactory.getLogger(SecurityAlertService.class);

    private final JdbcTemplate jdbc;

    public SecurityAlertService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public void record(String kind, String reason, HttpServletRequest request) {
        String ip = request == null ? "" : request.getRemoteAddr();
        log.warn("安全告警 kind={} reason={} ip={}", kind, reason, ip);
        try {
            jdbc.update("INSERT INTO aix_security_alert(kind, detail, client_ip, created_at) VALUES(?,?,?,?)",
                    kind, trim(reason), trim(ip), System.currentTimeMillis());
        } catch (RuntimeException e) {
            log.error("写入安全告警失败: {}", e.getMessage());
        }
    }

    private static String trim(String value) {
        if (value == null) {
            return "";
        }
        return value.length() > 500 ? value.substring(0, 500) : value;
    }
}
