package local.aix.totp.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import local.aix.totp.config.AppProperties;
import local.aix.totp.model.AppSession;
import local.aix.totp.service.CryptoService;
import local.aix.totp.service.SessionService;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Session gate for pages and local APIs. Webhook, signed entry, open API and static
 * resources are public and authenticate through their own signatures.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class SessionAuthFilter extends OncePerRequestFilter {
    private final SessionService sessions;
    private final SecurityAlertService alerts;

    public SessionAuthFilter(SessionService sessions, SecurityAlertService alerts) {
        this.sessions = sessions;
        this.alerts = alerts;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        String path = request.getRequestURI();
        String context = request.getContextPath();
        if (context != null && !context.isEmpty() && path.startsWith(context)) {
            path = path.substring(context.length());
        }

        AppSession user = sessions.resolveFromRequest(request, SessionService.USER_COOKIE);
        AppSession admin = sessions.resolveFromRequest(request, SessionService.ADMIN_COOKIE);
        request.setAttribute("userSession", user);
        request.setAttribute("adminSession", admin);

        boolean statusEndpoint = path.equals("/api/session") || path.equals("/api/admin/session");
        boolean loginEndpoint = path.equals("/api/admin/login") || path.equals("/admin/login")
                || path.equals("/admin-login.html");
        boolean adminArea = path.startsWith("/admin/") || path.equals("/admin")
                || path.startsWith("/api/admin/");
        boolean userArea = path.startsWith("/api/totp/") || path.equals("/app");
        boolean needsAdmin = adminArea && !statusEndpoint && !loginEndpoint;
        boolean needsUser = userArea;

        if (needsAdmin && admin == null) {
            reject(request, response, true);
            return;
        }
        if (needsUser && user == null) {
            reject(request, response, false);
            return;
        }

        String method = request.getMethod().toUpperCase(java.util.Locale.ROOT);
        boolean stateChanging = method.equals("POST") || method.equals("PUT")
                || method.equals("PATCH") || method.equals("DELETE");
        boolean csrfProtected = stateChanging && (path.startsWith("/api/totp/")
                || path.startsWith("/api/admin/")) && !path.equals("/api/admin/login");
        if (csrfProtected) {
            AppSession active = needsAdmin ? admin : user;
            String supplied = request.getHeader("X-CSRF-Token");
            if (active == null || supplied == null
                    || !CryptoService.constantEquals(active.csrfToken().getBytes(StandardCharsets.UTF_8),
                    supplied.getBytes(StandardCharsets.UTF_8))) {
                alerts.record("CSRF_REJECTED", "会话 CSRF 令牌无效", request);
                writeJson(response, HttpStatus.FORBIDDEN, "CSRF 令牌无效");
                return;
            }
        }
        chain.doFilter(request, response);
    }

    private void reject(HttpServletRequest request, HttpServletResponse response, boolean admin)
            throws IOException {
        if (request.getRequestURI().startsWith("/api/")) {
            writeJson(response, HttpStatus.UNAUTHORIZED, "会话已失效，请重新从平台进入");
        } else {
            try {
                response.sendRedirect(admin ? "/admin/login" : "/enter");
            } catch (IOException e) {
                throw new IllegalStateException("重定向失败", e);
            }
        }
    }

    private static void writeJson(HttpServletResponse response, HttpStatus status, String message)
            throws IOException {
        response.setStatus(status.value());
        response.setContentType("application/json;charset=UTF-8");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", false);
        body.put("message", message);
        response.getWriter().write(new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(body));
    }
}
