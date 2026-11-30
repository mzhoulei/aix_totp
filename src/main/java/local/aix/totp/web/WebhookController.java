package local.aix.totp.web;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import local.aix.totp.security.SignatureService;
import local.aix.totp.service.CallbackService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;

/** Single signed JSON webhook endpoint for all five platform events. */
@RestController
@RequestMapping("/webhook")
public class WebhookController {
    private static final Logger log = LoggerFactory.getLogger(WebhookController.class);

    private final SignatureService signatureService;
    private final CallbackService callbackService;
    private final ObjectMapper objectMapper;

    public WebhookController(SignatureService signatureService, CallbackService callbackService,
                             ObjectMapper objectMapper) {
        this.signatureService = signatureService;
        this.callbackService = callbackService;
        this.objectMapper = objectMapper;
    }

    @PostMapping(value = "/aixlong", consumes = MediaType.APPLICATION_JSON_VALUE,
            produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Map<String, Object>> handle(HttpServletRequest request) {
        byte[] rawBody;
        try {
            // Read the ORIGINAL bytes before any JSON parsing / re-serialization.
            rawBody = request.getInputStream().readAllBytes();
        } catch (IOException e) {
            return ResponseEntity.ok(failure("读取请求体失败"));
        }
        if (!signatureService.verifyWebhook(request, rawBody)) {
            return ResponseEntity.ok(failure("签名校验失败"));
        }
        try {
            JsonNode body = objectMapper.readTree(rawBody);
            String eventType = body == null ? null : body.path("eventType").asText(null);
            CallbackService.Result result = callbackService.handle(eventType, body);
            return ResponseEntity.ok(result.toMap());
        } catch (Exception e) {
            log.error("处理回调失败: {}", e.getMessage(), e);
            return ResponseEntity.ok(failure("处理回调失败: " + e.getMessage()));
        }
    }

    private static Map<String, Object> failure(String message) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", false);
        body.put("message", message);
        return body;
    }
}
