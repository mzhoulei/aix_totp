package local.aix.totp.service;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import local.aix.totp.config.AppProperties;
import local.aix.totp.model.AppSession;
import local.aix.totp.repository.SessionRepository;
import org.springframework.stereotype.Service;

import java.security.SecureRandom;
import java.util.Base64;

/** Database-backed bearer sessions. Only the SHA-256 hash of a token is persisted. */
@Service
public class SessionService {
    public static final String USER_COOKIE = "aix_session";
    public static final String ADMIN_COOKIE = "aix_admin_session";
    public static final String LOCAL_ADMIN_USER = "LOCAL_ADMIN";

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();

    private final SessionRepository repository;
    private final AppProperties props;

    public SessionService(SessionRepository repository, AppProperties props) {
        this.repository = repository;
        this.props = props;
    }

    public record NewSession(AppSession session, String rawToken) {
    }

    public NewSession create(String userNo, Long instanceId, String role) {
        String rawToken = randomToken();
        long now = System.currentTimeMillis();
        String tokenHash = props.sha256Hex(rawToken);
        AppSession session = new AppSession(tokenHash, userNo, instanceId, role,
                randomToken(), now + (long) props.getSessionTtlHours() * 3_600_000L, now);
        repository.insert(session);
        return new NewSession(session, rawToken);
    }

    public AppSession resolve(String rawToken) {
        if (rawToken == null || rawToken.isBlank()) {
            return null;
        }
        AppSession session = repository.findByTokenHash(props.sha256Hex(rawToken));
        if (session == null) {
            return null;
        }
        if (session.expiresAt() <= System.currentTimeMillis()) {
            repository.deleteByTokenHash(session.tokenHash());
            return null;
        }
        return session;
    }

    public AppSession resolveFromRequest(HttpServletRequest request, String cookieName) {
        return resolve(readCookie(request, cookieName));
    }

    public String readCookie(HttpServletRequest request, String cookieName) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null) {
            return null;
        }
        for (Cookie cookie : cookies) {
            if (cookieName.equals(cookie.getName())) {
                return cookie.getValue();
            }
        }
        return null;
    }

    public void invalidate(String rawToken) {
        if (rawToken != null && !rawToken.isBlank()) {
            repository.deleteByTokenHash(props.sha256Hex(rawToken));
        }
    }

    /** Called on every signed entry: logout old sessions before establishing the new one. */
    public void clearAllForUser(String userNo) {
        repository.deleteAllForUser(userNo);
    }

    public void clearByInstance(long instanceId) {
        repository.deleteByInstanceId(instanceId);
    }

    public void writeUserCookie(HttpServletResponse response, String token) {
        writeCookie(response, USER_COOKIE, token);
    }

    public void writeAdminCookie(HttpServletResponse response, String token) {
        writeCookie(response, ADMIN_COOKIE, token);
    }

    public void clearUserCookie(HttpServletResponse response) {
        clearCookie(response, USER_COOKIE);
    }

    public void clearAdminCookie(HttpServletResponse response) {
        clearCookie(response, ADMIN_COOKIE);
    }

    private void writeCookie(HttpServletResponse response, String name, String value) {
        int maxAge = props.getSessionTtlHours() * 3600;
        StringBuilder header = new StringBuilder(name).append('=').append(value)
                .append("; Path=/; Max-Age=").append(maxAge)
                .append("; HttpOnly; SameSite=Lax");
        if (props.getPublicOrigin().startsWith("https://")) {
            header.append("; Secure");
        }
        response.addHeader("Set-Cookie", header.toString());
    }

    private void clearCookie(HttpServletResponse response, String name) {
        response.addHeader("Set-Cookie", name + "=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax");
    }

    private static String randomToken() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return ENCODER.encodeToString(bytes);
    }
}
