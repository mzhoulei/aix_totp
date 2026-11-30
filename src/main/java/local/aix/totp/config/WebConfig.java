package local.aix.totp.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.ViewControllerRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Configuration
public class WebConfig implements WebMvcConfigurer {
    @Override
    public void addViewControllers(ViewControllerRegistry registry) {
        registry.addViewController("/").setViewName("forward:/enter.html");
        registry.addViewController("/app").setViewName("forward:/app.html");
        registry.addViewController("/admin").setViewName("forward:/admin.html");
        registry.addViewController("/admin/login").setViewName("forward:/admin-login.html");
    }
}
