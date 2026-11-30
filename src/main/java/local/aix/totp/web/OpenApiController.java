package local.aix.totp.web;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import local.aix.totp.config.AppProperties;
import local.aix.totp.model.Instance;
import local.aix.totp.repository.InstanceRepository;
import local.aix.totp.security.SignatureService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Optional signed open API used as a fallback reconciliation source. */
@RestController
@RequestMapping("/api/openapi")
public class OpenApiController {
    private final SignatureService signatureService;
    private final InstanceRepository instances;
    private final ObjectMapper objectMapper;
    private final AppProperties props;

    public OpenApiController(SignatureService signatureService, InstanceRepository instances,
                             ObjectMapper objectMapper, AppProperties props) {
        this.signatureService = signatureService;
        this.instances = instances;
        this.objectMapper = objectMapper;
        this.props = props;
    }

    @GetMapping("/users/{userNo}")
    public ResponseEntity<Map<String, Object>> user(@PathVariable String userNo, HttpServletRequest request) {
        if (!authorized(request)) {
            return unauthorized();
        }
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("userNo", userNo);
        List<Instance> owned = instances.findByUserNo(userNo);
        for (Instance instance : owned) {
            if (instance.userInfoJson() == null || instance.userInfoJson().isBlank()) {
                continue;
            }
            try {
                JsonNode user = objectMapper.readTree(instance.userInfoJson());
                data.put("nickname", user.path("nickname").asText(null));
                data.put("avatar", user.path("avatar").asText(null));
                data.put("mobile", user.path("mobile").asText(null));
                data.put("email", user.path("email").asText(null));
            } catch (IOException ignored) {
                // Ignore malformed profile JSON; instance data is still useful.
            }
            break;
        }
        data.put("instances", owned.stream().map(this::instanceSummary).toList());
        return ResponseEntity.ok(envelope(data));
    }

    @GetMapping("/instances/{instanceNo}")
    public ResponseEntity<Map<String, Object>> instance(@PathVariable String instanceNo,
                                                        HttpServletRequest request) {
        if (!authorized(request)) {
            return unauthorized();
        }
        Instance instance = instances.findByPlatformInstanceId(instanceNo);
        if (instance == null) {
            instance = instances.findByOrderNo(instanceNo);
        }
        if (instance == null) {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("success", false);
            body.put("message", "实例不存在");
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(body);
        }
        return ResponseEntity.ok(envelope(instanceDetail(instance)));
    }

    private boolean authorized(HttpServletRequest request) {
        try {
            // GET has an empty body; the trailing newline is preserved by the signer.
            byte[] raw = request.getInputStream().readAllBytes();
            return signatureService.verifyOpenApi(request, raw);
        } catch (IOException e) {
            return false;
        }
    }

    private static ResponseEntity<Map<String, Object>> unauthorized() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", false);
        body.put("message", "签名校验失败");
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(body);
    }

    private static Map<String, Object> envelope(Map<String, Object> data) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", true);
        body.put("data", data);
        return body;
    }

    private Map<String, Object> instanceSummary(Instance instance) {
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("instanceNo", instance.platformInstanceId());
        data.put("platformOrderNo", instance.platformOrderNo());
        data.put("status", instance.status());
        data.put("expireTime", instance.expireTime());
        return data;
    }

    private Map<String, Object> instanceDetail(Instance instance) {
        Map<String, Object> data = instanceSummary(instance);
        data.put("platformUserNo", instance.platformUserNo());
        data.put("appId", instance.appId());
        data.put("appName", instance.appName());
        data.put("instanceName", instance.instanceName());
        data.put("expireTimeText", instance.expireTime() == null ? null
                : Instant.ofEpochMilli(instance.expireTime()).toString());
        data.put("serverTime", System.currentTimeMillis());
        data.put("timeZone", props.getZoneId().getId());
        return data;
    }
}
