package local.aix.totp.web;

import jakarta.servlet.http.HttpServletRequest;
import local.aix.totp.config.AppProperties;
import local.aix.totp.model.AppSession;
import local.aix.totp.model.Instance;
import local.aix.totp.service.InstanceService;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

@RestController
public class SessionController {
    private final InstanceService instances;
    private final AppProperties props;

    public SessionController(InstanceService instances, AppProperties props) {
        this.instances = instances;
        this.props = props;
    }

    @GetMapping("/api/session")
    public Map<String, Object> current(HttpServletRequest request) {
        AppSession session = (AppSession) request.getAttribute("userSession");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("authenticated", session != null);
        if (session == null) {
            return body;
        }
        Instance instance = instances.findById(session.instanceId());
        body.put("userNo", session.platformUserNo());
        body.put("instanceNo", instance == null ? null : instance.platformInstanceId());
        body.put("platformOrderNo", instance == null ? null : instance.platformOrderNo());
        body.put("appName", instance == null ? null : instance.appName());
        body.put("status", instance == null ? null : instance.status());
        body.put("expireTime", instance == null ? null : instance.expireTime());
        body.put("readOnly", instance != null && instance.expireTime() != null
                && instance.expireTime() < System.currentTimeMillis());
        body.put("csrfToken", session.csrfToken());
        return body;
    }

    @GetMapping("/api/admin/session")
    public Map<String, Object> admin(HttpServletRequest request) {
        AppSession session = (AppSession) request.getAttribute("adminSession");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("enabled", props.isLocalAdminEnabled());
        body.put("authenticated", session != null);
        if (session != null) {
            body.put("csrfToken", session.csrfToken());
        }
        return body;
    }
}
