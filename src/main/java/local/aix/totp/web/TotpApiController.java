package local.aix.totp.web;

import jakarta.servlet.http.HttpServletRequest;
import local.aix.totp.model.AppSession;
import local.aix.totp.model.Instance;
import local.aix.totp.service.InstanceService;
import local.aix.totp.service.QrCodeService;
import local.aix.totp.service.TotpService;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.io.InputStream;
import java.util.LinkedHashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/totp")
public class TotpApiController {
    private final TotpService totp;
    private final InstanceService instances;
    private final QrCodeService qrCodes;

    public TotpApiController(TotpService totp, InstanceService instances, QrCodeService qrCodes) {
        this.totp = totp;
        this.instances = instances;
        this.qrCodes = qrCodes;
    }

    @GetMapping("/accounts")
    public Map<String, Object> list(HttpServletRequest request) {
        Instance instance = guard(request, false);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", true);
        body.put("readOnly", readOnly(instance));
        body.put("accounts", totp.list(instance.id()));
        return body;
    }

    @PostMapping("/accounts")
    public Map<String, Object> create(HttpServletRequest request, @RequestBody Map<String, Object> payload) {
        Instance instance = guard(request, true);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", true);
        body.put("account", totp.create(instance.id(), str(payload, "label"), str(payload, "issuer"),
                str(payload, "secret"), str(payload, "uri"), integer(payload.get("digits")),
                integer(payload.get("period")), str(payload, "algorithm")));
        return body;
    }

    /** Parses a QR image in memory. The image is never stored; only parsed metadata is returned. */
    @PostMapping("/qrcode/parse")
    public Map<String, Object> parseQr(HttpServletRequest request, @RequestParam("file") MultipartFile file) {
        guard(request, false);
        if (file == null || file.isEmpty()) {
            throw new IllegalArgumentException("请先选择二维码图片");
        }
        QrCodeService.Parsed parsed;
        try (InputStream in = file.getInputStream()) {
            parsed = qrCodes.parse(in.readAllBytes());
        } catch (IOException e) {
            throw new IllegalArgumentException("读取二维码图片失败，请重新上传");
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", true);
        body.put("type", parsed.type());
        body.put("uri", parsed.uri());
        body.put("secret", parsed.secret());
        body.put("label", parsed.label());
        body.put("issuer", parsed.issuer());
        body.put("algorithm", parsed.algorithm());
        body.put("digits", parsed.digits());
        body.put("period", parsed.period());
        return body;
    }

    @GetMapping("/accounts/{uuid}/export")
    public Map<String, Object> export(HttpServletRequest request, @PathVariable String uuid) {
        Instance instance = guard(request, false);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", true);
        body.put("account", totp.export(instance.id(), uuid));
        return body;
    }

    @PutMapping("/accounts/{uuid}")
    public Map<String, Object> update(HttpServletRequest request, @PathVariable String uuid,
                                      @RequestBody Map<String, Object> payload) {
        Instance instance = guard(request, true);
        totp.update(instance.id(), uuid, str(payload, "label"), str(payload, "issuer"));
        return Map.of("success", true);
    }

    private Instance guard(HttpServletRequest request, boolean write) {
        AppSession session = (AppSession) request.getAttribute("userSession");
        if (session == null || session.instanceId() == null) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "会话无效");
        }
        Instance instance = instances.findById(session.instanceId());
        if (instance == null) {
            throw new ApiException(HttpStatus.FORBIDDEN, "实例不存在");
        }
        if (!instance.platformUserNo().equals(session.platformUserNo())) {
            throw new ApiException(HttpStatus.FORBIDDEN, "租户不匹配");
        }
        if (instance.isDeactivated()) {
            throw new ApiException(HttpStatus.FORBIDDEN, "实例已停用，请联系平台处理");
        }
        if (write && readOnly(instance)) {
            throw new ApiException(HttpStatus.FORBIDDEN, "实例已到期，无法修改数据");
        }
        return instance;
    }

    private static boolean readOnly(Instance instance) {
        return instance.expireTime() != null && instance.expireTime() < System.currentTimeMillis();
    }

    private static String str(Map<String, Object> payload, String key) {
        Object value = payload.get(key);
        return value == null ? null : value.toString();
    }

    private static Integer integer(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof Number number) {
            return number.intValue();
        }
        return Integer.valueOf(value.toString().trim());
    }
}
