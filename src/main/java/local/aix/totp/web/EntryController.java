package local.aix.totp.web;

import local.aix.totp.model.Instance;
import local.aix.totp.security.SecurityAlertService;
import local.aix.totp.security.SignatureService;
import local.aix.totp.service.InstanceService;
import local.aix.totp.service.SessionService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/** Bearer-style signed entry: verify, logout old sessions, establish a fresh tenant session. */
@Controller
public class EntryController {
    private static final Logger log = LoggerFactory.getLogger(EntryController.class);

    private final SignatureService signatureService;
    private final InstanceService instances;
    private final SessionService sessions;
    private final SecurityAlertService alerts;

    public EntryController(SignatureService signatureService, InstanceService instances,
                           SessionService sessions, SecurityAlertService alerts) {
        this.signatureService = signatureService;
        this.instances = instances;
        this.sessions = sessions;
        this.alerts = alerts;
    }

    @GetMapping("/enter")
    public String enter(HttpServletRequest request, HttpServletResponse response) {
        if (request.getParameter("signature") == null && request.getParameter("platformOrderNo") == null) {
            return "forward:/enter.html";
        }
        if (!signatureService.verifyEntry(request)) {
            return "redirect:/enter.html?error=signature";
        }
        String appId = request.getParameter("platformAppId");
        String platformInstanceId = request.getParameter("platformInstanceId");
        String orderNo = request.getParameter("platformOrderNo");
        String userNo = request.getParameter("platformUserNo");
        String entry = request.getParameter("platformEntry");

        Instance instance;
        try {
            instance = instances.findOrCreatePending(orderNo, userNo, appId);
        } catch (RuntimeException e) {
            log.warn("签名入口定位实例失败: {}", e.getMessage());
            return "redirect:/enter.html?error=instance";
        }
        if (!userNo.equals(instance.platformUserNo())) {
            alerts.record("ENTRY_TENANT_MISMATCH", "签名用户的租户编号与开通订单不一致", request);
            return "redirect:/enter.html?error=tenant";
        }
        instances.bindPlatformInstanceId(instance, platformInstanceId);

        // Binding can replay a DEACTIVATE_INSTANCE that arrived before this entry. Never
        // create a fresh session for an instance that is no longer active.
        Instance current = instances.findById(instance.id());
        if (current == null || current.isDeactivated()) {
            sessions.clearAllForUser(userNo);
            sessions.invalidate(sessions.readCookie(request, SessionService.USER_COOKIE));
            sessions.clearUserCookie(response);
            alerts.record("ENTRY_INSTANCE_DEACTIVATED", "实例已停用，签名入口不建立会话", request);
            return "redirect:/enter.html?error=deactivated";
        }

        // Bearer credential: log out all prior sessions of this user AND the presented
        // session (which may belong to a different user), then create exactly one new one.
        sessions.clearAllForUser(userNo);
        sessions.invalidate(sessions.readCookie(request, SessionService.USER_COOKIE));
        SessionService.NewSession session = sessions.create(userNo, current.id(), "USER");
        sessions.writeUserCookie(response, session.rawToken());

        return "admin".equalsIgnoreCase(entry) ? "redirect:/app?entry=admin" : "redirect:/app";
    }
}
